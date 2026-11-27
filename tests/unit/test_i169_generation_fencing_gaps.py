"""Issue #169 AC1 - the holes the frozen set could not see.

RED at base, GREEN after a correct fix. These checks close three proven
holes in ``tests/unit/test_i169_generation_write_fencing.py``:

  1. the GENERATION-0 hole: the frozen set only ever writes with a captured
     generation of 1, so a fix that refuses EVERY generation-0 write (the
     store mutant ``AND generation <> 0``) passes all nine frozen AC1
     checks while breaking the legitimate completion of an UNFENCED legacy
     row by its OWN executor;
  2. the DIRECT-``None`` hole: the frozen reconcile check accepts EITHER a
     closed signature OR a refused write, so a SIGNATURE-ONLY fix (the
     annotation changed to ``int``, the runtime behaviour untouched) passes
     it while a literal ``None`` still terminalizes a fenced row;
  3. the FALSE TERMINAL EVENT hole: the frozen checks only look at the
     row's status, so a fix that gates the store write but forgets to gate
     ``complete_inline``'s ``op.completed`` / ``op.failed`` emission on the
     transition's ``moved`` result publishes a terminal event against a row
     a newer executor still owns.

Every check drives the REAL ``hyperv_mcp.operations`` helpers against a REAL
``hyperv_mcp.statestore`` store, and reads the REAL event rows back with
``store.events_after`` - no monkeypatched ``emit``.

DISCRIMINATING checks, and the one concrete mutation that kills each:

  test_a_none_generation_fed_to_the_reconcile_core_never_lands_on_a_fenced_row
      killed by a SIGNATURE-ONLY conversion of the reconcile core
      (``generation: int`` instead of ``generation: int | None``) that leaves
      the store feed un-coerced: a literal ``None`` still reaches
      ``op_transition``, the store drops the ownership predicate and the
      write lands on the fenced row (the status assertion fires).

  test_a_refused_inline_completion_publishes_no_terminal_event
      killed by emitting the terminal event UNCONDITIONALLY (the ``moved``
      gate missing from ``complete_inline``): the store write is refused, the
      row correctly stays ``working``, but a false ``op.completed`` (or
      ``op.failed``) is published against the newer executor's row (the
      event assertion fires).

PRESERVING checks (GREEN before the fix and GREEN after it):

  test_own_executor_at_generation_zero_still_completes_the_unfenced_legacy_row
      an UNFENCED legacy row at generation 0, completed by its OWN executor
      (captured generation 0) through the REAL ``complete_inline``, must
      become ``completed`` at generation 0 - a real 0 predicate MATCHES
      generation 0. This is what kills the store mutant that refuses only
      generation 0.
  test_own_executor_at_generation_zero_still_completes_through_the_post_body_terminal
      the same own-executor property through the post-body terminal of
      ``operations._execute_body``.
  test_an_accepted_inline_completion_publishes_exactly_one_terminal_event
      an ACCEPTED inline completion (the row's own executor, generation 1)
      must publish exactly one ``op.completed`` and no ``op.failed`` - the
      ``moved`` gate must not swallow the legitimate terminal event.

What is faked: nothing beyond the module's own seams - a real temp SQLite
store behind ``operations.store_for``, the shipped helpers driven directly,
and the classed-admission budget sized the way the server sizes it. No
Hyper-V, no PowerShell, no network.
"""

from __future__ import annotations

import contextvars
import threading
from pathlib import Path

import pytest

from hyperv_mcp import admission, operations, statestore
from hyperv_mcp.config import Config

OP_TOOL = "hyperv_checkpoint_create"
AGENT = "agent-a"
_TREE_SRC = (Path(__file__).resolve().parents[2] / "src" / "hyperv_mcp").resolve()

#: The terminal events an op row's own lifecycle publishes.
_TERMINAL_KINDS = ("op.completed", "op.failed")


# ---------------------------------------------------------------------------
# fixtures and helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _tree_under_test():
    """The imported package must be the tree under test, never an installed
    copy of it (the venv carries one)."""
    imported = Path(operations.__file__).resolve()
    assert imported.is_relative_to(_TREE_SRC), (
        f"the imported hyperv_mcp is not the tree under test: {imported} (expected under {_TREE_SRC})"
    )


@pytest.fixture()
def ops_store(tmp_path, monkeypatch):
    """A real per-test Store behind the operations.store_for seam, closed on
    teardown (the Windows file-lock teardown hazard)."""
    store = statestore.open(str(tmp_path / "i169-gaps.db"))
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


def _unfenced_legacy_row(store: statestore.Store, op_id: str) -> None:
    """The legacy shape BEFORE anyone takes the row: a working row at
    generation 0 whose own executor still owns it."""
    _row(store, op_id, 0)
    row = store.op_get(op_id)
    assert row.generation == 0 and row.status == statestore.OP_WORKING, row.as_dict()


def _fenced_legacy_row(store: statestore.Store, op_id: str) -> None:
    """The legacy shape AFTER a replacement executor takes the row: fenced
    0 -> 1, still working, but the OLD executor holds the captured
    generation 0."""
    _row(store, op_id, 0)
    assert store.op_fence(op_id) == 1
    row = store.op_get(op_id)
    assert row.generation == 1 and row.status == statestore.OP_WORKING, row.as_dict()


def _inline_ctx(cfg: Config, op_id: str, generation: int = 0) -> dict:
    """The inline route's op-context shape, carrying the CAPTURED generation
    of the executor that owns the attempt."""
    return {"cfg": cfg, "op_id": op_id, "agent": AGENT, "generation": generation}


def _run_body_isolated(*args, **kwargs) -> None:
    """Drive _execute_body inside a throwaway context (the op ContextVars it
    sets stay in the copied context, never the test's)."""
    contextvars.copy_context().run(lambda: operations._execute_body(*args, **kwargs))


def _terminal_events(store: statestore.Store, op_id: str) -> list[str]:
    """The REAL terminal event kinds published for `op_id` (read back from
    the event log, never from a patched ``emit``)."""
    return [
        str(event.get("kind"))
        for event in store.events_after(AGENT, 0)
        if str(event.get("ref_id")) == op_id and str(event.get("kind")) in _TERMINAL_KINDS
    ]


# ---------------------------------------------------------------------------
# PRESERVING - the generation-0 hole (the store mutant that refuses only 0)
# ---------------------------------------------------------------------------


def test_own_executor_at_generation_zero_still_completes_the_unfenced_legacy_row(ops_store):
    """The row's OWN executor, on an UNFENCED legacy row, must still be able
    to complete it - at captured generation 0.

    A real 0 generation is a REAL ownership predicate (``AND generation = 0``),
    and it MATCHES a row that is still at generation 0. A fix that turns the
    captured 0 into "no predicate" (the base's ``or None`` tail) lets the
    write land ANYWHERE; a fix that refuses generation 0 outright (the store
    mutant ``AND generation <> 0``) breaks the legitimate legacy completion.
    Only the fail-closed ``int(... or 0)`` form satisfies both.

    GREEN at base (the base's unfenced write lands on the row it owns) and
    GREEN after a correct fix (a real 0 predicate matches generation 0)."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _unfenced_legacy_row(store, "i169-gap-own-gen0")

    operations.complete_inline(_inline_ctx(cfg, "i169-gap-own-gen0", 0), {"ok": True, "status": "done"})

    row = store.op_get("i169-gap-own-gen0")
    assert row.status == statestore.OP_COMPLETED and row.generation == 0, (
        "issue #169 (the generation-0 hole): the row's OWN executor (captured "
        "generation 0) must still complete an UNFENCED legacy row - a real 0 "
        "predicate MATCHES generation 0, so refusing generation 0 would break "
        f"the legitimate completion path: {row.as_dict()}"
    )


def test_own_executor_at_generation_zero_still_completes_through_the_post_body_terminal(
    ops_store, admission_env
):
    """The same own-executor property on the DETACHED path: the post-body
    terminal of ``operations._execute_body`` must complete an UNFENCED legacy
    row for the executor that owns it (captured generation 0).

    This is the second half of the generation-0 mutant: a fix that fences
    the post-body terminal by refusing generation 0 (or that drops the
    generation from that write) breaks the ordinary legacy completion.

    GREEN at base (the base's unfenced post-body terminal lands on the row it
    owns) and GREEN after a correct fix (a real 0 predicate matches
    generation 0)."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _unfenced_legacy_row(store, "i169-gap-own-gen0-body")

    _run_body_isolated(
        cfg,
        "i169-gap-own-gen0-body",
        OP_TOOL,
        lambda **kwargs: {"ok": True, "status": "created"},
        {"vm_name": "i169-vm"},
        AGENT,
        store,
        threading.Event(),
        generation=0,
    )

    row = store.op_get("i169-gap-own-gen0-body")
    assert row.status == statestore.OP_COMPLETED and row.generation == 0, (
        "issue #169 (the generation-0 hole on the post-body terminal): the "
        "row's OWN executor (captured generation 0) must still complete an "
        "UNFENCED legacy row through the post-body terminal - refusing "
        f"generation 0 would break the legitimate completion path: {row.as_dict()}"
    )


# ---------------------------------------------------------------------------
# DISCRIMINATING - the direct-None landing and the false terminal event
# ---------------------------------------------------------------------------


def test_a_none_generation_fed_to_the_reconcile_core_never_lands_on_a_fenced_row(ops_store):
    """A literal ``None`` fed to ``operations._reconcile_interrupted_commit_core``
    must NEVER terminalize a row a newer executor owns.

    The frozen AC1 check accepts EITHER a closed signature OR a refused
    write, so a SIGNATURE-ONLY conversion (``generation: int``) passes it -
    but Python does not enforce annotations: the ``None`` still reaches
    ``op_transition`` at runtime and lands. This check demands the RUNTIME
    behaviour: the write must be refused whatever the caller passes.

    RED at base: the write carries no ownership predicate, so it lands on
    the fenced row (the status leaves ``working``). GREEN after a correct
    fix: the store feed is coerced to a real generation, so the predicate is
    present and the fenced row is refused."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _fenced_legacy_row(store, "i169-gap-recon-none")

    operations._reconcile_interrupted_commit_core(
        store, cfg, "i169-gap-recon-none", AGENT, None, RuntimeError("interrupted")
    )

    row = store.op_get("i169-gap-recon-none")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169 (the reconcile core's parameter pass-through site): a "
        "literal None generation landed on a row a newer executor owns (the "
        "write carried no ownership predicate) - the fix must fence the "
        f"WRITE, not only the annotation: {row.as_dict()}"
    )


def test_a_refused_inline_completion_publishes_no_terminal_event(ops_store):
    """A REFUSED inline completion must publish NO terminal event.

    Two independent defects meet here. At base the write itself is
    unfenced, so the row MOVES (the completion lands on the fenced row) -
    that is why this check is RED at base. After the write is correctly
    fenced the row must stay ``working`` AND no ``op.completed`` /
    ``op.failed`` may be published for it: the terminal event follows the
    TRANSITION (the shape ``_safe_transition`` and the reconcile core
    already have). A fix that fences the write but keeps emitting
    unconditionally publishes a FALSE terminal event against the newer
    executor's working row - this check stays RED for that reason.

    Both arms are covered: the completed branch (``{"ok": True, ...}``) and
    the failed branch (``{"ok": False, "error": "x", "error_class":
    "transport"}``)."""
    store = ops_store
    cfg = Config(unrestricted=True)

    _fenced_legacy_row(store, "i169-gap-refused-ok")
    operations.complete_inline(_inline_ctx(cfg, "i169-gap-refused-ok", 0), {"ok": True, "status": "done"})
    row = store.op_get("i169-gap-refused-ok")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169 (the aliased capture in complete_inline): a LEGACY "
        "generation-0 executor's completion terminalized a row whose "
        f"authority moved (the write carried no ownership predicate): {row.as_dict()}"
    )
    kinds = _terminal_events(store, "i169-gap-refused-ok")
    assert not kinds, (
        "issue #169 (the refused inline completion): the store write was "
        "refused (the row stayed working) but a terminal event was still "
        f"published for it: {kinds} - the event must follow the transition"
    )

    _fenced_legacy_row(store, "i169-gap-refused-fail")
    operations.complete_inline(
        _inline_ctx(cfg, "i169-gap-refused-fail", 0),
        {"ok": False, "error": "x", "error_class": "transport"},
    )
    row = store.op_get("i169-gap-refused-fail")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169 (the aliased capture in complete_inline, failed arm): a "
        "LEGACY generation-0 executor's failure terminalized a row whose "
        f"authority moved (the write carried no ownership predicate): {row.as_dict()}"
    )
    kinds = _terminal_events(store, "i169-gap-refused-fail")
    assert not kinds, (
        "issue #169 (the refused inline failure): the store write was "
        "refused (the row stayed working) but a terminal event was still "
        f"published for it: {kinds} - the event must follow the transition"
    )


def test_an_accepted_inline_completion_publishes_exactly_one_terminal_event(ops_store):
    """The complement of the refused case: an ACCEPTED inline completion
    (the row's OWN executor, generation 1) must publish EXACTLY ONE
    ``op.completed`` and no ``op.failed`` - and the accepted failure arm
    exactly one ``op.failed`` and no ``op.completed``.

    This is what keeps the ``moved`` gate honest: gating the terminal event
    on the transition must not swallow the legitimate one (a fix that never
    emits leaves the event log empty for a completed op).

    GREEN at base and GREEN after a correct fix."""
    store = ops_store
    cfg = Config(unrestricted=True)

    _row(store, "i169-gap-accepted-ok", 1)
    operations.complete_inline(_inline_ctx(cfg, "i169-gap-accepted-ok", 1), {"ok": True, "status": "done"})
    row = store.op_get("i169-gap-accepted-ok")
    assert row.status == statestore.OP_COMPLETED, (
        "issue #169: the row's OWN executor (its captured generation still "
        f"matches) must still be able to complete the row: {row.as_dict()}"
    )
    kinds = _terminal_events(store, "i169-gap-accepted-ok")
    assert kinds == ["op.completed"], (
        "issue #169 (the accepted inline completion): exactly one "
        f"op.completed must be published for a completed row, got {kinds}"
    )

    _row(store, "i169-gap-accepted-fail", 1)
    operations.complete_inline(
        _inline_ctx(cfg, "i169-gap-accepted-fail", 1),
        {"ok": False, "error": "x", "error_class": "transport"},
    )
    row = store.op_get("i169-gap-accepted-fail")
    assert row.status == statestore.OP_FAILED, (
        "issue #169: the row's OWN executor must still be able to fail the "
        f"row through the inline failure arm: {row.as_dict()}"
    )
    kinds = _terminal_events(store, "i169-gap-accepted-fail")
    assert kinds == ["op.failed"], (
        "issue #169 (the accepted inline failure): exactly one op.failed must "
        f"be published for a failed row, got {kinds}"
    )
