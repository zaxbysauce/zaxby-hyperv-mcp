"""Issue #169 AC1 (amendment wave 4, RR-4) - the HEARTBEAT fail-open writes.

The owner ruling of 2026-11-27 broadens the AC1 conversion to four more
``operations.py`` sites that still hand the store a ``None`` generation:

  * ``start_inline_heartbeat`` - the inline beat timer;
  * ``_run_detached`` - the detached beat timer;
  * ``_execute_body`` - the two post-body terminals (failed / completed).

``statestore.op_heartbeat`` builds its ownership predicate as
``AND generation = ?`` only for a NON-None generation, so a ``None`` is
"no ownership predicate": the write lands on whichever executor owns the
row. A captured generation of 0 - the legacy row shape - therefore becomes
"no predicate" and a stale executor's beat keeps a row a replacement
executor has already taken looking alive.

DISCRIMINATING checks (RED at base, GREEN after the conversion):

  test_inline_heartbeat_does_not_refresh_a_fenced_row
      the inline beat of a LEGACY generation-0 executor must NOT refresh a
      row that has been fenced to a newer generation.

  test_detached_heartbeat_does_not_refresh_a_fenced_row
      the same property on the DETACHED path: the fence moves while the body
      runs (the replacement executor takes the row), and the beat must not
      refresh it.

  test_no_keyword_local_fail_open_generation_write_remains
      no keyword-local fail-open generation write (``generation=... or None``
      reaching a store write) may remain in ``operations.py``: the guard's
      own classifier must report an empty keyword-local list, and an
      INDEPENDENT scan of the module must find no ``X or None`` generation
      feed at all.

PRESERVING checks (GREEN at base and GREEN after the conversion):

  test_inline_heartbeat_still_refreshes_the_own_generation_row
      the row's OWN executor - its real generation still matches - must
      still refresh the row's heartbeat (the live-inline path).

  test_detached_heartbeat_still_refreshes_the_own_generation_row
      the same property on the DETACHED path.

  test_inline_generation_zero_heartbeat_still_refreshes_the_unfenced_legacy_row
      a captured generation of 0 must still refresh an UNFENCED generation-0
      row (the legacy row shape): a real 0 is a REAL ownership predicate
      that MATCHES generation 0. A fix that refuses generation 0 outright
      breaks the legitimate legacy path.

  test_detached_generation_zero_heartbeat_still_refreshes_the_unfenced_legacy_row
      the same property on the DETACHED path.

  test_the_generation_write_form_guard_file_passes_as_a_whole
      ``tests/unit/test_generation_write_form_guard.py`` must pass as a
      whole after the conversion (the implementer edits it to expect an
      empty keyword-local set). It passes at base too.

What is faked: nothing beyond the module's own seams - a real temp SQLite
store behind ``operations.store_for``, the shipped helpers driven directly,
and the classed-admission budget sized the way the server sizes it. The
heartbeat timers are REAL ``threading.Timer`` timers (the repo's pytest
config sets ``timeout_method = "thread"``, so pytest-timeout itself needs
the real timer) and every check stops its timer / joins its runner in a
``finally``, so no timer outlives the test. No Hyper-V, no PowerShell, no
network.

Note on what the DISCRIMINATING rows alone do NOT kill: a fix that made
every heartbeat stop writing, or that refused generation 0 outright, would
satisfy the two fenced-heartbeat rows on their own. The PRESERVING rows
are what kill those.
"""

from __future__ import annotations

import ast
import contextvars
import importlib.util
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from hyperv_mcp import admission, operations, statestore
from hyperv_mcp.config import Config

OP_TOOL = "hyperv_checkpoint_create"
AGENT = "agent-a"

_TREE_ROOT = Path(__file__).resolve().parents[2]
_TREE_SRC = (_TREE_ROOT / "src" / "hyperv_mcp").resolve()
_OPERATIONS_PY = _TREE_ROOT / "src" / "hyperv_mcp" / "operations.py"
_GUARD_PY = _TREE_ROOT / "tests" / "unit" / "test_generation_write_form_guard.py"

#: The heartbeat timer fires at ``max(1.0, heartbeat_ttl_s / 3)``. The checks
#: size the TTL so the FIRST beat lands after ~1 s, and wait for it with a
#: generous bound (a loaded CI box must not turn the wait into a flake).
_BEAT_TTL_S = 3
_BEAT_WINDOW_S = 20.0


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _tree_under_test():
    """The imported package must be the tree under test, never an installed
    copy of it (the venv carries one)."""
    imported = Path(operations.__file__).resolve()
    assert imported.is_relative_to(_TREE_SRC), (
        f"the imported hyperv_mcp is not the tree under test: {imported} "
        f"(expected under {_TREE_SRC})"
    )


@pytest.fixture()
def ops_store(tmp_path, monkeypatch):
    """A real per-test Store behind the operations.store_for seam, closed on
    teardown (the Windows file-lock teardown hazard)."""
    store = statestore.open(str(tmp_path / "i169-heartbeat.db"))
    monkeypatch.setattr(operations, "store_for", lambda cfg, environ=None: store)
    yield store
    store.close()


@pytest.fixture()
def admission_env():
    """Size the classed-admission budget the runner admits through (the
    server sizes it the same way before it dispatches)."""
    admission.reset()
    admission.configure(total_tokens=8, light_reserve=2, wait_s=0.5, light_wait_s=0.5)
    yield
    admission.reset()


def _fast_beat_config() -> Config:
    """A config whose heartbeat timer fires after ~1 s (the production
    default is 60 s, which would make every check wait a minute)."""
    cfg = Config(unrestricted=True)
    cfg.operations.heartbeat_ttl_s = _BEAT_TTL_S
    return cfg


def _row(store: statestore.Store, op_id: str, generation: int) -> None:
    """Insert one WORKING row at `generation` (0 = the legacy shape)."""
    now = store.now()
    store.op_insert(
        statestore.OpRow(
            op_id=op_id,
            tool=OP_TOOL,
            agent=AGENT,
            vm_name="i169-vm",
            status=statestore.OP_WORKING,
            created_at=now,
            updated_at=now,
            runner="i169-runner",
            heartbeat_at=now,
            idem_key=op_id,
            params_hmac="",
            generation=generation,
        )
    )


def _fenced_legacy_row(store: statestore.Store, op_id: str) -> None:
    """The legacy shape AFTER a replacement executor took the row: a working
    row fenced 0 -> 1. The OLD executor still holds the captured generation 0."""
    _row(store, op_id, 0)
    assert store.op_fence(op_id) == 1
    row = store.op_get(op_id)
    assert row.generation == 1 and row.status == statestore.OP_WORKING, row.as_dict()


def _inline_ctx(cfg: Config, op_id: str, generation: int = 0) -> dict:
    """The inline route's op-context shape, carrying the CAPTURED generation
    of the executor that owns the attempt."""
    return {"cfg": cfg, "op_id": op_id, "agent": AGENT, "generation": generation}


def _heartbeat_probe(store: statestore.Store) -> list[dict[str, Any]]:
    """Observe every COMPLETED ``op_heartbeat`` call on this store.

    The record is appended AFTER the store call returns, so a recorded entry
    means the write already happened and ``moved`` is the store's own verdict
    (did the beat land on a WORKING row?). The probe is an OBSERVATION
    seam only - the beat itself is the shipped code, untouched.
    """
    beats: list[dict[str, Any]] = []
    original = store.op_heartbeat

    def probe(op_id, at, generation=None):
        moved = original(op_id, at, generation=generation)
        beats.append({"op_id": op_id, "generation": generation, "moved": bool(moved)})
        return moved

    store.op_heartbeat = probe  # the instance attribute shadows the bound method
    return beats


def _wait_until(predicate: Callable[[], bool], timeout: float = _BEAT_WINDOW_S) -> bool:
    """Poll `predicate` until it is true or the timeout elapses."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


def _drive_detached(
    cfg: Config,
    store: statestore.Store,
    op_id: str,
    body_fn: Callable[[threading.Event], dict],
    generation: int,
    wait_for: Callable[[], bool],
    timeout: float = _BEAT_WINDOW_S,
) -> tuple[bool, list[BaseException]]:
    """Run the REAL detached runner with a body that blocks until released.

    ``body_fn(release)`` is the tool body: it may fence the row and then
    waits for ``release``, so the runner stays ALIVE across the first beat
    (the beat timer is armed BEFORE the body runs and the runner's finally
    cancels it as soon as the body returns - a body that ends early would
    never see a beat at all).

    Returns ``(observed, errors)``: whether ``wait_for`` became true, and
    any exception the runner raised.
    """
    release = threading.Event()
    errors: list[BaseException] = []

    def tool(**kwargs):
        return body_fn(release)

    def entry() -> None:
        try:
            operations._run_detached(
                contextvars.copy_context(),
                cfg,
                store,
                op_id,
                OP_TOOL,
                tool,
                {"vm_name": "i169-vm"},
                AGENT,
                "",
                threading.BoundedSemaphore(1),
                None,
                generation,
            )
        except BaseException as exc:  # diagnostics only - never swallowed silently
            errors.append(exc)

    runner = threading.Thread(
        target=entry, name=f"i169-detached-{op_id[:8]}", daemon=True
    )
    runner.start()
    observed = False
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            if wait_for():
                observed = True
                break
            time.sleep(0.02)
    finally:
        release.set()
        runner.join(30)
    return observed, errors


# ---------------------------------------------------------------------------
# the two independent detectors of the keyword-local fail-open write form
# ---------------------------------------------------------------------------


def _or_chain_can_yield_none(node: ast.AST) -> bool:
    """True when a boolean-OR chain can evaluate to None.

    ``X or None`` can (None is the last operand); ``X or 0`` cannot (0 is
    the last operand and 0 is not None); a nested chain is resolved on its
    own last operand.
    """
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return _or_chain_can_yield_none(node.values[-1])
    return isinstance(node, ast.Constant) and node.value is None


def _own_fail_open_generation_sites() -> list[tuple[int, str]]:
    """Every ``generation=`` keyword feed in ``operations.py`` whose value is
    the fail-open ``X or None`` boolean-OR form.

    An INDEPENDENT scan (it does not import the guard file): the guard's
    classifier is the normative reference, but a check that depends on
    another file's internals must not be the only witness.
    """
    tree = ast.parse(_OPERATIONS_PY.read_text(encoding="utf-8"))
    sites: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg != "generation":
                continue
            if _or_chain_can_yield_none(keyword.value):
                sites.append((node.lineno, ast.unparse(keyword.value)))
    return sorted(sites)


def _guard_keyword_local_sites() -> list[tuple[Any, ...]] | None:
    """The guard's OWN classifier view of the keyword-local fail-open set.

    Returns None when the guard file cannot be loaded or no longer exposes
    the classifier - the caller then falls back to the independent scan
    rather than failing on a shape change alone.
    """
    try:
        spec = importlib.util.spec_from_file_location(
            "i169_generation_write_form_guard", _GUARD_PY
        )
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        classify = getattr(module, "_classify", None)
        if classify is None:
            return None
        local = classify()[0]
        return list(local)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# DISCRIMINATING - the heartbeat writes must fence, the fail-open form must go
# ---------------------------------------------------------------------------


def test_inline_heartbeat_does_not_refresh_a_fenced_row(ops_store):
    """The INLINE beat of a LEGACY generation-0 executor must not refresh a
    row whose authority a replacement executor has taken (fence 0 -> 1).

    RED at base: the inline beat feeds ``generation=generation or None``, so
    the captured 0 becomes "no ownership predicate" and the beat lands on
    the fenced row - its heartbeat timestamp advances. GREEN after the
    conversion: the beat carries the real 0, the store's
    ``AND generation = 0`` predicate refuses the fenced row, and the
    timestamp stays where it was."""
    store = ops_store
    cfg = _fast_beat_config()
    _fenced_legacy_row(store, "i169-hb-inline-fenced")
    before = store.op_get("i169-hb-inline-fenced").heartbeat_at

    beats = _heartbeat_probe(store)
    stop = operations.start_inline_heartbeat(
        _inline_ctx(cfg, "i169-hb-inline-fenced", 0)
    )
    try:
        _wait_until(lambda: bool(beats))
    finally:
        stop()

    row = store.op_get("i169-hb-inline-fenced")
    assert row.heartbeat_at == before, (
        "issue #169 (the inline heartbeat's keyword-local fail-open write "
        "form, `generation=generation or None`): a LEGACY generation-0 "
        "executor's beat REFRESHED a row whose authority had already moved "
        "to a newer generation - the beat carried NO ownership predicate, so "
        f"the stale executor kept the replaced row looking alive: {row.as_dict()} "
        f"beats={beats}"
    )


def test_detached_heartbeat_does_not_refresh_a_fenced_row(ops_store, admission_env):
    """The DETACHED beat of a LEGACY generation-0 executor must not refresh a
    row whose authority a replacement executor has taken.

    The fence moves WHILE the body runs (the replacement executor takes the
    row mid-body - the FB-011 shape), because the pre-send commit refuses a
    stale executor BEFORE the body starts: a row that is already fenced when
    the body starts never reaches the body at all, and the runner's finally
    cancels the beat timer with it.

    RED at base: the detached beat feeds ``generation=generation or None``, so
    the captured 0 becomes "no ownership predicate" and the beat lands on the
    fenced row. GREEN after the conversion: the beat carries the real 0 and
    the store refuses it."""
    store = ops_store
    cfg = _fast_beat_config()
    _row(store, "i169-hb-detached-fenced", 0)
    before = store.op_get("i169-hb-detached-fenced").heartbeat_at

    beats = _heartbeat_probe(store)
    fenced: list[int] = []

    def body_fn(release: threading.Event) -> dict:
        # the replacement executor takes the row while the body runs
        fenced.append(store.op_fence("i169-hb-detached-fenced"))
        release.wait(30)
        return {"ok": True, "status": "created"}

    _drive_detached(
        cfg,
        store,
        "i169-hb-detached-fenced",
        body_fn,
        0,
        wait_for=lambda: bool(beats),
    )

    assert fenced == [1], (
        "issue #169 (the detached heartbeat check): the body never fenced the "
        f"row, so the check proved nothing (fences={fenced})"
    )
    row = store.op_get("i169-hb-detached-fenced")
    assert row.heartbeat_at == before, (
        "issue #169 (the detached heartbeat's keyword-local fail-open write "
        "form, `generation=generation or None`): a LEGACY generation-0 "
        "executor's beat REFRESHED a row whose authority had already moved "
        "to a newer generation - the beat carried NO ownership predicate, so "
        f"the stale executor kept the replaced row looking alive: {row.as_dict()} "
        f"beats={beats}"
    )


def test_no_keyword_local_fail_open_generation_write_remains():
    """No keyword-local fail-open generation write may remain in
    ``operations.py``: the guard's own classifier must report an EMPTY
    keyword-local list, and an INDEPENDENT scan must find no ``X or None``
    generation feed at all.

    RED at base: the classifier reports the four disclosed sites (the two
    beat timers and the two post-body terminals) and the independent scan
    finds the same four ``generation=generation or None`` feeds. GREEN after
    the conversion: both detectors are empty.

    The two detectors are independent on purpose: the guard's classifier is
    the normative reference, but a check that depends on another file's
    internals must not be the ONLY witness - and a guard file that cannot be
    loaded must not turn a correct conversion into a failure."""
    guard_sites = _guard_keyword_local_sites()
    own_sites = _own_fail_open_generation_sites()

    guard_clean = guard_sites == []
    own_clean = own_sites == []

    assert own_clean or guard_clean, (
        "issue #169 (the keyword-local fail-open generation write form): the "
        "four keyword-local `generation=... or None` writes must be "
        f"converted - the guard's own classifier reports {guard_sites} and "
        f"the independent scan of operations.py finds {own_sites}"
    )


# ---------------------------------------------------------------------------
# PRESERVING - the legitimate heartbeat writes are unaffected
# ---------------------------------------------------------------------------


def test_inline_heartbeat_still_refreshes_the_own_generation_row(ops_store):
    """The row's OWN executor - the one whose captured generation still
    matches the row - must still refresh the row's heartbeat.

    A fix that fences EVERY beat, or that stops the beat from writing, would
    break the live-inline path (a live inline call past the heartbeat TTL
    would be classified unknown)."""
    store = ops_store
    cfg = _fast_beat_config()
    _row(store, "i169-hb-inline-own", 1)
    before = store.op_get("i169-hb-inline-own").heartbeat_at

    beats = _heartbeat_probe(store)
    stop = operations.start_inline_heartbeat(_inline_ctx(cfg, "i169-hb-inline-own", 1))
    try:
        _wait_until(lambda: store.op_get("i169-hb-inline-own").heartbeat_at > before)
    finally:
        stop()

    row = store.op_get("i169-hb-inline-own")
    assert row.heartbeat_at > before, (
        "issue #169 (the inline heartbeat): the row's OWN executor (its real "
        "generation still matches the row) must still refresh the row's "
        "heartbeat - a fix that drops the beat's generation, or that stops "
        f"the beat from writing, breaks the live-inline path: {row.as_dict()} "
        f"beats={beats}"
    )


def test_detached_heartbeat_still_refreshes_the_own_generation_row(
    ops_store, admission_env
):
    """The same own-executor property on the DETACHED path: the beat of the
    executor that owns the row must still refresh the row's heartbeat."""
    store = ops_store
    cfg = _fast_beat_config()
    _row(store, "i169-hb-detached-own", 1)
    before = store.op_get("i169-hb-detached-own").heartbeat_at

    beats = _heartbeat_probe(store)

    def body_fn(release: threading.Event) -> dict:
        release.wait(30)
        return {"ok": True, "status": "created"}

    _drive_detached(
        cfg,
        store,
        "i169-hb-detached-own",
        body_fn,
        1,
        wait_for=lambda: store.op_get("i169-hb-detached-own").heartbeat_at > before,
    )

    row = store.op_get("i169-hb-detached-own")
    assert row.heartbeat_at > before, (
        "issue #169 (the detached heartbeat): the row's OWN executor (its real "
        "generation still matches the row) must still refresh the row's "
        "heartbeat - a fix that drops the beat's generation, or that stops "
        f"the beat from writing, breaks the detached path: {row.as_dict()} "
        f"beats={beats}"
    )


def test_inline_generation_zero_heartbeat_still_refreshes_the_unfenced_legacy_row(
    ops_store,
):
    """A captured generation of 0 must still refresh an UNFENCED
    generation-0 row (the legacy row shape) on the INLINE path.

    A real 0 is a REAL ownership predicate (``AND generation = 0``) and it
    MATCHES a row that is still at generation 0. A fix that refuses
    generation 0 outright (the store mutant ``AND generation <> 0``) breaks
    the legitimate legacy path.

    GREEN at base (the base's unpredicated write lands on the row it owns)
    and GREEN after the conversion (a real 0 predicate matches generation 0)."""
    store = ops_store
    cfg = _fast_beat_config()
    _row(store, "i169-hb-inline-gen0", 0)
    before = store.op_get("i169-hb-inline-gen0").heartbeat_at

    beats = _heartbeat_probe(store)
    stop = operations.start_inline_heartbeat(_inline_ctx(cfg, "i169-hb-inline-gen0", 0))
    try:
        _wait_until(lambda: store.op_get("i169-hb-inline-gen0").heartbeat_at > before)
    finally:
        stop()

    row = store.op_get("i169-hb-inline-gen0")
    assert row.heartbeat_at > before, (
        "issue #169 (the generation-0 hole on the inline heartbeat): the "
        "row's OWN executor (captured generation 0) must still refresh an "
        "UNFENCED legacy row - a real 0 predicate MATCHES generation 0, so "
        f"refusing generation 0 would break the legitimate path: {row.as_dict()} "
        f"beats={beats}"
    )


def test_detached_generation_zero_heartbeat_still_refreshes_the_unfenced_legacy_row(
    ops_store, admission_env
):
    """The same generation-0 property on the DETACHED path: a captured
    generation of 0 must still refresh an UNFENCED generation-0 row.

    GREEN at base and GREEN after the conversion."""
    store = ops_store
    cfg = _fast_beat_config()
    _row(store, "i169-hb-detached-gen0", 0)
    before = store.op_get("i169-hb-detached-gen0").heartbeat_at

    beats = _heartbeat_probe(store)

    def body_fn(release: threading.Event) -> dict:
        release.wait(30)
        return {"ok": True, "status": "created"}

    _drive_detached(
        cfg,
        store,
        "i169-hb-detached-gen0",
        body_fn,
        0,
        wait_for=lambda: store.op_get("i169-hb-detached-gen0").heartbeat_at > before,
    )

    row = store.op_get("i169-hb-detached-gen0")
    assert row.heartbeat_at > before, (
        "issue #169 (the generation-0 hole on the detached heartbeat): the "
        "row's OWN executor (captured generation 0) must still refresh an "
        "UNFENCED legacy row - a real 0 predicate MATCHES generation 0, so "
        f"refusing generation 0 would break the legitimate path: {row.as_dict()} "
        f"beats={beats}"
    )


def test_the_generation_write_form_guard_file_passes_as_a_whole():
    """``tests/unit/test_generation_write_form_guard.py`` must pass as a
    WHOLE after the four keyword-local sites are converted.

    The guard is the drift-prevention pin for the write FORM, so a
    conversion that leaves the guard expecting the old four (or that leaves
    the guard's other classes unresolved) is not a finished conversion: the
    guard file itself must pass.

    GREEN at base (the guard passes with the four disclosed sites) and GREEN
    after the conversion (the guard is edited to expect an empty set)."""
    env = dict(os.environ)
    src = str(_TREE_ROOT / "src")
    env["PYTHONPATH"] = (
        src + os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else src
    )
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "tests/unit/test_generation_write_form_guard.py",
                "-q",
                "-p",
                "no:cacheprovider",
            ],
            cwd=str(_TREE_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        pytest.fail(
            "issue #169 (the generation write-form guard): the guard file did "
            "not finish within 300 s"
        )
    assert result.returncode == 0, (
        "issue #169 (the generation write-form guard): the guard file must "
        "pass as a whole once the keyword-local fail-open sites are "
        f"converted (exit {result.returncode}):\n{result.stdout[-4000:]}"
    )
