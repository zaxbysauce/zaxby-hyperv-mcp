"""Issue #169 AC1: keep the generation-write classifier's DETECTION live.

The write-form guard expects empty fail-open classes, so its pins only assert
ABSENCE: a classifier that stops detecting a class satisfies every one of
them and the whole suite stays green while a fail-open generation write is
present in the tree. These tests restore each former write form in an
isolated copy of the real operations.py and require the classifier - and the
guard's own absence pin - to report it, so a blinded classifier is caught.

Every case names the EXACT identities the classifier must report: a canary
that accepts "some site of the class" is satisfied by a sibling site and
would let the restored one go unnoticed.
"""

from __future__ import annotations

import ast
import contextvars
import importlib.util
import threading
import time
import uuid
from pathlib import Path
from types import ModuleType

import pytest

from hyperv_mcp import admission, operations, statestore
from hyperv_mcp.config import Config

_TREE_ROOT = Path(__file__).resolve().parents[2]
_OPERATIONS_PY = _TREE_ROOT / "src" / "hyperv_mcp" / "operations.py"
_GUARD_PY = _TREE_ROOT / "tests" / "unit" / "test_generation_write_form_guard.py"

# The four classes the guard classifies a generation feed into, and the index
# `_classify()` returns them in.
_CLASS_INDEX = {"local": 0, "aliased": 1, "parameter": 2, "direct": 3}

# One case per former fail-open form. "expected" holds the EXACT identities
# the classifier must report for the restored form (plus the parameter
# flags), and "pins" the guard's own absence pins that must fire on the copy.
_CANARIES = (
    {
        "name": "complete-inline-aliased",
        "class": "aliased",
        "expected": (
            (("complete_inline", "op_transition", "OP_FAILED"), None),
            (("complete_inline", "op_transition", "OP_COMPLETED"), None),
        ),
        "pins": ("test_no_aliased_fail_open_write_exists",),
        "anchor": (
            '        agent = str(op_ctx.get("agent") or "")\n'
            '        generation = int(op_ctx.get("generation") or 0)\n'
            "        store = store_for(cfg)"
        ),
        "replacement": (
            '        agent = str(op_ctx.get("agent") or "")\n'
            '        generation = int(op_ctx.get("generation") or 0) or None\n'
            "        store = store_for(cfg)"
        ),
    },
    {
        "name": "inline-heartbeat-keyword-local",
        "class": "local",
        "expected": ((("start_inline_heartbeat", "op_heartbeat", None), None),),
        "pins": ("test_no_keyword_local_fail_open_write_exists",),
        "anchor": (
            "        try:\n"
            "            store.op_heartbeat(op_id, store.now(), generation=generation)\n"
            "        except Exception:"
        ),
        "replacement": (
            "        try:\n"
            "            store.op_heartbeat(op_id, store.now(), "
            "generation=generation or None)\n"
            "        except Exception:"
        ),
    },
    {
        "name": "detached-heartbeat-keyword-local",
        "class": "local",
        "expected": ((("_run_detached", "op_heartbeat", None), None),),
        "pins": ("test_no_keyword_local_fail_open_write_exists",),
        "anchor": (
            "        try:\n"
            "            store.op_heartbeat(op_id, store.now(), generation=generation)\n"
            "            if presented_lease:"
        ),
        "replacement": (
            "        try:\n"
            "            store.op_heartbeat(op_id, store.now(), "
            "generation=generation or None)\n"
            "            if presented_lease:"
        ),
    },
    {
        "name": "post-body-keyword-local",
        "class": "local",
        "expected": ((("_execute_body", "_safe_transition", "OP_FAILED"), None),),
        "pins": ("test_no_keyword_local_fail_open_write_exists",),
        "anchor": (
            "                error_class=error_class,\n"
            '                result_json=pswindows.redact(text), '
            'result_size=len(text.encode("utf-8")),\n'
            "                generation=generation,\n"
            "            )"
        ),
        "replacement": (
            "                error_class=error_class,\n"
            '                result_json=pswindows.redact(text), '
            'result_size=len(text.encode("utf-8")),\n'
            "                generation=generation or None,\n"
            "            )"
        ),
    },
    {
        "name": "reconcile-core-parameter",
        "class": "parameter",
        "expected": (
            (("_reconcile_interrupted_commit_core", "op_transition", "OP_FAILED"),
             (True, True)),
        ),
        "pins": (
            "test_no_admitting_parameter_pass_through_site_exists",
            "test_no_reachable_parameter_pass_through_site_exists",
        ),
        "probe": (
            "\n\ndef _i169_none_reachability_probe():\n"
            '    _reconcile_interrupted_commit_core(None, None, "", "", '
            "None, Exception())\n"
        ),
        "anchor": (
            "            updated_at=store.now(),\n"
            "            # The parameter remains Optional, but coerce at the store feed\n"
            "            # so this write stays fenced whatever a caller passes.\n"
            "            generation=int(generation or 0),\n"
            "            pre_body_terminal=True,"
        ),
        "replacement": (
            "            updated_at=store.now(),\n"
            "            # The parameter remains Optional, but coerce at the store feed\n"
            "            # so this write stays fenced whatever a caller passes.\n"
            "            generation=generation,\n"
            "            pre_body_terminal=True,"
        ),
    },
    {
        "name": "safe-transition-parameter",
        "class": "parameter",
        "expected": (
            (("_safe_transition", "op_transition", None), (True, True)),
        ),
        "pins": (
            "test_no_admitting_parameter_pass_through_site_exists",
            "test_no_reachable_parameter_pass_through_site_exists",
        ),
        "probe": (
            "\n\ndef _i169_none_reachability_probe():\n"
            '    _safe_transition(None, "", "", "", None, "", generation=None)\n'
        ),
        "anchor": (
            "            # The parameter remains Optional, but coerce at the store feed\n"
            "            # so this write stays fenced whatever a caller passes.\n"
            "            generation=int(generation or 0), pre_body_terminal=pre_body_terminal,"
        ),
        "replacement": (
            "            # The parameter remains Optional, but coerce at the store feed\n"
            "            # so this write stays fenced whatever a caller passes.\n"
            "            generation=generation, pre_body_terminal=pre_body_terminal,"
        ),
    },
    {
        "name": "direct-expression-feed",
        "class": "direct",
        "expected": ((("_safe_transition", "op_transition", None), None),),
        "pins": ("test_no_direct_generation_form_is_unresolved",),
        "anchor": (
            "            # The parameter remains Optional, but coerce at the store feed\n"
            "            # so this write stays fenced whatever a caller passes.\n"
            "            generation=int(generation or 0), pre_body_terminal=pre_body_terminal,"
        ),
        "replacement": (
            "            # The parameter remains Optional, but coerce at the store feed\n"
            "            # so this write stays fenced whatever a caller passes.\n"
            "            generation=1 if flag else None, pre_body_terminal=pre_body_terminal,"
        ),
    },
)


def _load_guard(operations_path: Path) -> ModuleType:
    """Load a fresh guard copy and make it classify the supplied source."""
    name = f"i169_guard_canary_{uuid.uuid4().hex}"
    spec = importlib.util.spec_from_file_location(name, _GUARD_PY)
    if spec is None or spec.loader is None:
        pytest.fail(f"could not load generation-write guard from {_GUARD_PY}")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        pytest.fail(f"could not execute generation-write guard {_GUARD_PY}: {exc!r}")
    module._OPERATIONS = operations_path
    return module


def _restore_form(source: str, case: dict[str, object]) -> str:
    anchor = str(case["anchor"])
    assert source.count(anchor) == 1, (
        f"{case['name']}: expected one anchored form, found {source.count(anchor)}"
    )
    return source.replace(anchor, str(case["replacement"]), 1)


def _make_canary(tmp_path: Path, case: dict[str, object]) -> tuple[Path, ModuleType]:
    original = _OPERATIONS_PY.read_text(encoding="utf-8")
    changed = _restore_form(original, case) + str(case.get("probe", ""))
    copy_path = tmp_path / f"operations-{case['name']}-{uuid.uuid4().hex}.py"
    copy_path.write_text(changed, encoding="utf-8")
    return copy_path, _load_guard(copy_path)


def _class_sites(module: ModuleType, case: dict[str, object]) -> list[tuple]:
    """The classified sites of the case's class.

    The direct class also carries the guard's reviewed OMITTED and reference
    entries; only the direct FORMS (the entries of three or fewer elements)
    are the class's own findings.
    """
    sites = module._classify()[_CLASS_INDEX[str(case["class"])]]
    if case["class"] == "direct":
        sites = [site for site in sites if len(site) <= 3]
    return list(sites)


def _site_key(site: tuple) -> tuple:
    identity = site[0]
    flags = (site[3], site[4]) if len(site) > 4 else None
    return (identity, flags)


def _assert_expected_sites(sites: list[tuple], case: dict[str, object]) -> None:
    """Every expected identity must be reported, with the expected flags."""
    found = [_site_key(site) for site in sites]
    missing = [
        expected for expected in case["expected"]  # type: ignore[union-attr]
        if expected not in found
    ]
    assert not missing, (
        f"{case['name']}: the classifier did not report {missing}; "
        f"it reported {found}"
    )


def _assert_pins_raise(module: ModuleType, case: dict[str, object]) -> None:
    for pin_name in case["pins"]:  # type: ignore[union-attr]
        pin = getattr(module, pin_name, None)
        assert pin is not None, f"{case['name']}: the guard has no pin {pin_name}"
        assert pin.__globals__ is module.__dict__, (
            f"{case['name']}: {pin_name} does not use the loaded guard globals"
        )
        with pytest.raises(AssertionError, match="AC1:"):
            pin()


def _assert_canary_detected(module: ModuleType, case: dict[str, object]) -> None:
    _assert_expected_sites(_class_sites(module, case), case)
    _assert_pins_raise(module, case)


def test_restored_fail_open_forms_trip_their_classifier_and_absence_pin(
    tmp_path: Path,
):
    """Every one of the restored forms must land in its expected class."""
    for case in _CANARIES:
        _copy_path, module = _make_canary(tmp_path, case)
        _assert_canary_detected(module, case)


@pytest.mark.parametrize(
    "case", _CANARIES, ids=[str(item["name"]) for item in _CANARIES]
)
def test_each_canary_requires_every_expected_identity(
    tmp_path: Path, case: dict[str, object]
):
    """Dropping ONE expected identity must turn the canary red.

    Without this, a canary that accepts "some site of the class" is satisfied
    by a sibling site: suppressing the OP_COMPLETED alias report while the
    OP_FAILED one is still reported leaves such a canary green.
    """
    _copy_path, module = _make_canary(tmp_path, case)
    sites = _class_sites(module, case)
    assert sites, f"{case['name']}: the restored form was not classified at all"
    identity = case["expected"][0][0]  # type: ignore[index]
    doctored = [site for site in sites if site[0] != identity]
    assert doctored != sites, (
        f"{case['name']}: the expected identity {identity} was not among the "
        "reported sites"
    )
    with pytest.raises(AssertionError):
        _assert_expected_sites(doctored, case)


@pytest.mark.parametrize(
    "case", _CANARIES, ids=[str(item["name"]) for item in _CANARIES]
)
def test_each_canary_kills_a_blinded_classifier(
    tmp_path: Path, case: dict[str, object]
):
    """Blinding one class's detection must turn that class's canary red.

    The guard's own absence pins PASS under the same blind - that false
    green is exactly what these canaries exist to catch.
    """
    _copy_path, module = _make_canary(tmp_path, case)
    kind = str(case["class"])
    if kind in ("local", "aliased"):
        module._can_be_none = lambda _node, _scopes, _seen: False
    elif kind == "parameter":
        original_param_table = module._param_table

        def closed_param_table(func, annotation_shadow=frozenset()):
            table = original_param_table(func, annotation_shadow)
            return {
                name: {**entry, "admits_none": False}
                for name, entry in table.items()
            }

        module._param_table = closed_param_table
        # The REACHABLE pin reads the reachability verdict, so the blind has
        # to cover that path too - otherwise the guard would still report the
        # site as reachable and this would not be a blind at all.
        module._reachable_with_none = lambda *args, **kwargs: False
    else:
        module._direct_form_is_closed = lambda _node, _shadowed=frozenset(): True

    with pytest.raises(AssertionError):
        _assert_expected_sites(_class_sites(module, case), case)
    # The guard's own pins stay GREEN under the blind: that is the false
    # green this canary closes.
    for pin_name in case["pins"]:  # type: ignore[union-attr]
        getattr(module, pin_name)()


def _or_chain_can_yield_none(node: ast.AST) -> bool:
    """True when a boolean-OR generation feed can evaluate to None.

    This mirrors the guard's own rule: in an OR chain a TRUTHY CONSTANT
    earlier operand ends the chain (`generation or None` after a constant 1
    can never be None), so only the LAST operand decides. Counting a closed
    feed such as `generation=1 or None` as fail-open would make the head
    check fail on a safe expression.
    """
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        for earlier in node.values[:-1]:
            if isinstance(earlier, ast.Constant) and earlier.value:
                return False
        return _or_chain_can_yield_none(node.values[-1])
    return isinstance(node, ast.Constant) and node.value is None


def _own_fail_open_generation_sites() -> list[tuple[int, str]]:
    """The independent scan of operations.py's fail-open generation feeds."""
    tree = ast.parse(_OPERATIONS_PY.read_text(encoding="utf-8"))
    sites = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg != "generation":
                continue
            if _or_chain_can_yield_none(keyword.value):
                sites.append((node.lineno, ast.unparse(keyword.value)))
    return sorted(sites)


def test_the_independent_scan_separates_a_closed_feed_from_a_fail_open_one():
    """A closed OR feed is not fail-open; the disclosed form still is."""
    closed = ast.parse("store.op_transition(op_id, generation=1 or None)", mode="eval")
    closed_value = closed.body.keywords[0].value  # type: ignore[attr-defined]
    assert not _or_chain_can_yield_none(closed_value), (
        "a truthy constant ends the OR chain: `generation=1 or None` can never "
        "be None and must not be reported"
    )
    fail_open = ast.parse(
        "store.op_transition(op_id, generation=generation or None)", mode="eval"
    )
    fail_open_value = fail_open.body.keywords[0].value  # type: ignore[attr-defined]
    assert _or_chain_can_yield_none(fail_open_value), (
        "`generation=generation or None` is the disclosed fail-open form"
    )


def test_guard_classifier_and_independent_scan_are_clean_at_head():
    """Both independent views must find no fail-open generation write."""
    module = _load_guard(_OPERATIONS_PY)
    local, aliased, parameter, _direct = module._classify()
    admitting = [site for site in parameter if site[3]]
    reachable = [site for site in parameter if site[4]]
    own_sites = _own_fail_open_generation_sites()
    assert not local, f"guard classifier found keyword-local feeds: {local}"
    assert not aliased, f"guard classifier found aliased feeds: {aliased}"
    assert not admitting, f"guard classifier found admitting parameter feeds: {admitting}"
    assert not reachable, f"guard classifier found reachable parameter feeds: {reachable}"
    assert not own_sites, f"independent AST scan found X or None generation feeds: {own_sites}"


def test_stale_inline_heartbeat_is_observed_and_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """Observe the store REFUSING a beat from a replaced executor.

    The production heartbeat arms a ``threading.Timer`` and its callback runs
    on that timer thread, which the production code CANCELS without joining
    (src/hyperv_mcp/operations.py:1201-1204). Observing a verdict from that
    thread would make this check depend on the callback's lifetime - a
    callback paused between the production stop-check and the store call can
    outlive any observation point. The timer is therefore stood in for by a
    stand-in that runs the FIRST callback synchronously in the calling
    thread: the production callback - the generation it captures and the
    store write it performs - is still the code under test, and the
    observation is deterministic.

    SCOPE: the inline heartbeat. The detached runner's beat has its own
    check in this file (`test_stale_detached_heartbeat_is_observed_and_refused`):
    the frozen detached check C27 asserts only that the row's heartbeat
    timestamp did not move, so a run in which no beat fired at all passes it.
    The PRESERVING rows C29-C32 are what keep a never-beats head from going
    green.
    """
    started: list[object] = []

    class _SynchronousTimer:
        """A Timer stand-in that runs the FIRST callback synchronously.

        The production heartbeat arms a fresh timer after every beat, so a
        stand-in that ran every callback would recurse forever; only the
        first armed timer fires here, exactly like a body that is stopped
        before the next interval elapses.
        """

        def __init__(self, interval, function):
            self.interval = interval
            self.function = function
            self.daemon = False

        def start(self):
            started.append(self)
            if len(started) == 1:
                self.function()

        def cancel(self):
            pass

    monkeypatch.setattr(threading, "Timer", _SynchronousTimer)

    store = statestore.open(str(tmp_path / "i169-fenced-beat.db"))
    monkeypatch.setattr(operations, "store_for", lambda _cfg, environ=None: store)
    op_id = "i169-stale-inline-heartbeat"
    now = store.now()
    store.op_insert(
        statestore.OpRow(
            op_id=op_id,
            tool="hyperv_checkpoint_create",
            agent="agent-a",
            vm_name="i169-vm",
            status=statestore.OP_WORKING,
            created_at=now,
            updated_at=now,
            runner="i169-runner",
            heartbeat_at=now,
            idem_key=op_id,
            params_hmac="",
            generation=0,
        )
    )
    assert store.op_fence(op_id) == 1
    fenced = store.op_get(op_id)
    assert fenced is not None and fenced.generation == 1

    beats: list[dict[str, object]] = []
    original_heartbeat = store.op_heartbeat

    def observe_heartbeat(op_id_arg, at, generation=None):
        moved = original_heartbeat(op_id_arg, at, generation=generation)
        beats.append({"generation": generation, "moved": moved})
        return moved

    store.op_heartbeat = observe_heartbeat
    cfg = Config(unrestricted=True)
    cfg.operations.heartbeat_ttl_s = 3
    stop = operations.start_inline_heartbeat(
        {"cfg": cfg, "op_id": op_id, "agent": "agent-a", "generation": 0}
    )
    try:
        stop()
        # The store refuses a beat that carries the STALE generation
        # (statestore.op_heartbeat's " AND generation = ?" predicate). This
        # call goes to the ORIGINAL method, so it cannot masquerade as the
        # production callback's observation.
        assert original_heartbeat(op_id, store.now(), generation=0) is False, (
            "the store accepted a heartbeat from the replaced executor"
        )
    finally:
        store.close()

    # The observation must come from the PRODUCTION callback: a direct
    # test-side store call cannot stand in for it.
    assert beats, "the production heartbeat performed no observed write"
    # EVERY observed beat must carry the stale generation and must be refused:
    # asserting the first observation alone would let a later accepted beat
    # pass.
    assert all(beat["generation"] == 0 for beat in beats), (
        f"unexpected beat generation: {beats}"
    )
    assert all(beat["moved"] is False for beat in beats), (
        "the store must refuse every stale beat after authority moves; "
        f"observed beats={beats}"
    )


def test_stale_detached_heartbeat_is_observed_and_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """The DETACHED runner's beat must be observed AND refused.

    The frozen detached check asserts only that the row's heartbeat timestamp
    did not move, so a run in which no beat fired at all passes it. This check
    observes the production callback's own verdict: a beat must have been
    recorded (the observation is the point) and every recorded beat must have
    been REFUSED by the store, because the row's authority had already moved
    to a newer generation.
    """
    store = statestore.open(str(tmp_path / "i169-detached-fenced-beat.db"))
    monkeypatch.setattr(operations, "store_for", lambda _cfg, environ=None: store)
    op_id = "i169-detached-stale-heartbeat"
    now = store.now()
    store.op_insert(
        statestore.OpRow(
            op_id=op_id,
            tool="hyperv_checkpoint_create",
            agent="agent-a",
            vm_name="i169-vm",
            status=statestore.OP_WORKING,
            created_at=now,
            updated_at=now,
            runner="i169-runner",
            heartbeat_at=now,
            idem_key=op_id,
            params_hmac="",
            generation=0,
        )
    )
    beats: list[dict[str, object]] = []
    original_heartbeat = store.op_heartbeat

    def observe_heartbeat(op_id_arg, at, generation=None):
        moved = original_heartbeat(op_id_arg, at, generation=generation)
        beats.append({"generation": generation, "moved": moved})
        return moved

    store.op_heartbeat = observe_heartbeat

    cfg = Config(unrestricted=True)
    cfg.operations.heartbeat_ttl_s = 3
    # The runner admits the call through the classed-admission core before
    # the body runs; without a budget it refuses there and the body - and with
    # it the beat - never happens. Sized like the frozen heartbeat checks.
    admission.reset()
    admission.configure(total_tokens=8, light_reserve=2, wait_s=0.5, light_wait_s=0.5)
    release = threading.Event()
    errors: list[BaseException] = []

    def tool(**_kwargs):
        # The replacement executor takes the row from INSIDE the body: the
        # runner's pre-body writes must still land (a fenced executor cannot
        # write), and only then does the captured generation (0) become stale.
        assert store.op_fence(op_id) == 1
        # The body blocks, so the runner stays ALIVE across its first beat.
        release.wait(30)
        return {"ok": True, "status": "created"}

    def entry() -> None:
        try:
            operations._run_detached(
                contextvars.copy_context(),
                cfg,
                store,
                op_id,
                "hyperv_checkpoint_create",
                tool,
                {"vm_name": "i169-vm"},
                "agent-a",
                "",
                threading.BoundedSemaphore(1),
                None,
                0,
            )
        except BaseException as exc:  # diagnostics only - never swallowed silently
            errors.append(exc)

    runner = threading.Thread(target=entry, name="i169-detached-stale", daemon=True)
    runner.start()
    observed = False
    deadline = time.monotonic() + 20.0
    try:
        while time.monotonic() < deadline:
            if beats:
                observed = True
                break
            time.sleep(0.02)
    finally:
        release.set()
        runner.join(30)
        admission.reset()

    assert observed, (
        "the detached heartbeat produced no observable write - the check would "
        "have passed without observing anything"
    )
    assert not errors, f"the detached runner raised: {errors!r}"
    assert all(beat["generation"] == 0 for beat in beats), (
        f"the detached beat carried an unexpected generation: {beats}"
    )
    assert all(beat["moved"] is False for beat in beats), (
        "the store must refuse every stale detached beat after authority "
        f"moves; observed beats={beats}"
    )
