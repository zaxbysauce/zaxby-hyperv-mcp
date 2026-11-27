"""Issue #169 AC1 - the three fail-open generation writes must fence.

RED at base, GREEN after the fix: at the base commit each of the three
sites issue #169 names can hand the store a ``None`` generation, and the
store reads ``None`` as "no ownership predicate"
(``statestore.op_transition`` builds ``AND generation = ?`` only for a
non-None value). A LEGACY generation-0 executor therefore terminal-writes
a row a newer executor already owns. After the fix the same three writes
carry a REAL generation and the store refuses them.

Every check drives the REAL ``hyperv_mcp.operations`` helpers against a
REAL ``hyperv_mcp.statestore`` store (``statestore.open`` - the public
entry point; the bare constructor creates no schema). The row shape is the
legacy one the issue names: a row minted at generation 0 whose authority a
replacement executor takes over (``store.op_fence``, 0 -> 1) while the OLD
executor still holds its captured generation 0.

DISCRIMINATING checks, and the one concrete mutation that kills each:

  test_complete_inline_refuses_a_fenced_legacy_row
      killed by re-introducing the aliased capture in ``complete_inline``
      (``generation = int(op_ctx.get("generation") or 0) or None``): the
      write loses its ownership predicate, lands on the fenced row, and the
      row's status leaves ``working`` - the status assertion fires.

  test_post_body_terminal_refuses_a_row_fenced_mid_body
      killed by re-introducing the fail-open feed at the two post-body
      terminals of ``_execute_body`` (``generation=generation or None``):
      the terminal loses its ownership predicate, lands on the row the
      replacement executor fenced while the body ran, and the status
      assertion fires.

  test_reconcile_core_cannot_write_an_unfenced_generation
      killed by leaving the reconcile core's ``generation`` parameter
      admitting ``None`` (``int | None``) AND letting its write carry that
      ``None``: the write lands on the fenced row and the parameter still
      admits ``None`` - the assertion fires. AC1 accepts EITHER conversion
      of that site (the admitting signature removed - the root cause's fix
      shape - OR the write refusing a ``None`` generation), so the check
      requires that at least one of the two holds.

PRESERVING checks (GREEN before the fix and GREEN after it):

  test_own_executor_write_with_its_real_generation_still_matches
      the row's OWN executor (writing with its real generation) still
      matches - the fix must not fence the legitimate write.
  test_post_body_terminal_still_completes_the_own_generation_row
      the row's OWN executor still completes the row through the post-body
      terminal - the fix must not drop the generation from that write.
  test_fail_inline_still_refuses_a_fenced_legacy_row
      the already fail-closed inline sibling is unaffected.
  test_busy_inline_still_refuses_a_fenced_legacy_row
      the already fail-closed inline sibling is unaffected.
  test_execute_body_pre_body_arm_still_refuses_a_fenced_row
      _execute_body's already fail-closed pre-body arm is unaffected.
  test_inline_reconcile_wrapper_still_refuses_a_fenced_legacy_row
      the already fail-closed inline reconcile wrapper is unaffected.

What is faked: nothing beyond the module's own seams - a real temp SQLite
store behind ``operations.store_for``, the shipped helpers driven directly,
and the classed-admission budget sized the way the server sizes it. No
Hyper-V, no PowerShell, no network.

Note on what the DISCRIMINATING rows alone do NOT kill: an over-broad
"fix" that made the store refuse EVERY write, or that stopped the
post-body terminal from landing at all, would satisfy the first two
DISCRIMINATING rows on their own. The PRESERVING rows are what kill
those: the row's OWN executor must still be able to write, through the
inline completion and through the post-body terminal.
"""

from __future__ import annotations

import contextvars
import inspect
import threading
import typing
from pathlib import Path
from types import NoneType

import pytest

from hyperv_mcp import admission, operations, statestore
from hyperv_mcp.config import Config

OP_TOOL = "hyperv_checkpoint_create"
_TREE_SRC = (Path(__file__).resolve().parents[2] / "src" / "hyperv_mcp").resolve()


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
    store = statestore.open(str(tmp_path / "i169-fencing.db"))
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
            agent="agent-a",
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
    """The legacy shape: a generation-0 row whose authority a replacement
    executor has taken (fence 0 -> 1). The OLD executor still holds the
    captured generation 0."""
    _row(store, op_id, 0)
    assert store.op_fence(op_id) == 1
    row = store.op_get(op_id)
    assert row.generation == 1 and row.status == statestore.OP_WORKING, row.as_dict()


def _inline_ctx(cfg: Config, op_id: str, generation: int = 0) -> dict:
    """The inline route's op-context shape, carrying the CAPTURED generation
    of the executor that owns the attempt."""
    return {"cfg": cfg, "op_id": op_id, "agent": "agent-a", "generation": generation}


def _run_body_isolated(*args, **kwargs) -> None:
    """Drive _execute_body inside a throwaway context (the op ContextVars it
    sets stay in the copied context, never the test's)."""
    contextvars.copy_context().run(lambda: operations._execute_body(*args, **kwargs))


def _parameter_admits_none(func, name: str) -> bool:
    """True when `func`'s `name` parameter can carry None.

    FAIL-CLOSED: an unannotated parameter, an unresolved annotation or a
    hint that cannot be resolved is reported as admitting None, because the
    analysis must never certify a feed closed that it cannot resolve."""
    try:
        hints = typing.get_type_hints(func)
    except Exception:
        return True
    hint = hints.get(name, inspect.Parameter.empty)
    if hint is inspect.Parameter.empty:
        return True
    if hint is None or hint is typing.Any:
        return True
    return NoneType in typing.get_args(hint)


# ---------------------------------------------------------------------------
# DISCRIMINATING - the three fail-open sites must not write unfenced
# ---------------------------------------------------------------------------


def test_complete_inline_refuses_a_fenced_legacy_row(ops_store):
    """The ALIASED capture (issue #169 Problem 1, site 1): `complete_inline`
    reads the captured generation with
    `int(op_ctx.get("generation") or 0) or None`, so a captured generation
    of 0 - the legacy row shape - becomes None, the store drops the
    ownership predicate, and the OLD executor's completion terminalizes
    the row the replacement executor owns (and clears its send mark).

    RED at base: the row's status leaves `working` (it becomes `completed`
    on a row whose generation is 1). GREEN after the fix: the capture
    reaches the store as a real 0 and the write is refused."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _fenced_legacy_row(store, "i169-alias")

    operations.complete_inline(_inline_ctx(cfg, "i169-alias", 0), {"ok": True, "status": "done"})

    row = store.op_get("i169-alias")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169 (the aliased capture in complete_inline): a LEGACY "
        "generation-0 executor's completion terminalized a row whose "
        f"authority moved (the write carried no ownership predicate): "
        f"{row.as_dict()}"
    )


def test_post_body_terminal_refuses_a_row_fenced_mid_body(ops_store, admission_env):
    """The PARAMETER pass-through site (issue #169 Problem 1, site 2) and
    its reachable callers: `_execute_body`'s post-body terminals feed
    `_safe_transition` with `generation or None`, so a captured generation
    of 0 - the legacy row shape - drops the ownership predicate at the
    moment the terminal is written.

    The fence here moves DURING the body (a replacement executor takes
    the row while the body is still running - the shape the FB-011 class
    describes), because the pre-send commit refuses a stale executor
    BEFORE the body starts: a row that is already fenced when the body
    starts never reaches the post-body terminal at all.

    RED at base: the post-body terminal lands on the fenced row (it
    becomes `completed`). GREEN after the fix: the terminal carries the
    real 0 and the store refuses it."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _row(store, "i169-post", 0)

    class _FencingTool:
        """The replacement executor takes the row while the body runs."""

        def __call__(self, **kwargs):
            assert store.op_fence("i169-post") == 1
            return {"ok": True, "status": "created"}

    _run_body_isolated(
        cfg,
        "i169-post",
        OP_TOOL,
        _FencingTool(),
        {"vm_name": "i169-vm"},
        "agent-a",
        store,
        threading.Event(),
        generation=0,
    )

    row = store.op_get("i169-post")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169 (the parameter pass-through site and its post-body "
        "callers): a LEGACY generation-0 executor's post-body terminal "
        "landed on the row a replacement executor took over mid-body (the "
        f"write carried no ownership predicate): {row.as_dict()}"
    )


def test_reconcile_core_cannot_write_an_unfenced_generation(ops_store):
    """The PARAMETER pass-through site (issue #169 Problem 1, site 3):
    `_reconcile_interrupted_commit_core` takes `generation: int | None`
    and forwards it verbatim, so the signature ADMITS the unfenced value
    even though today's callers pass the fail-closed `int(... or 0)`.

    AC1 accepts either conversion of that site - the admitting signature
    removed (the root cause's fix shape: `generation: int`) OR the write
    refusing a None generation - so the check requires that at least one
    of the two holds. At base BOTH are false.

    RED at base: the parameter still admits None AND the write lands on a
    row a newer executor owns. GREEN after the fix: the signature no
    longer admits None, or the None generation is refused."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _fenced_legacy_row(store, "i169-recon")

    admits_none = _parameter_admits_none(operations._reconcile_interrupted_commit_core, "generation")
    operations._reconcile_interrupted_commit_core(
        store, cfg, "i169-recon", "agent-a", None, RuntimeError("interrupted")
    )
    row = store.op_get("i169-recon")
    landed = row.status != statestore.OP_WORKING

    assert not (admits_none and landed), (
        "issue #169 (the reconcile core's parameter pass-through site): the "
        f"site still admits a None generation ({admits_none}) AND its write "
        f"still lands unfenced on a row a newer executor owns ({landed}): "
        f"{row.as_dict()}"
    )


# ---------------------------------------------------------------------------
# PRESERVING - the legitimate and already fail-closed writes are unaffected
# ---------------------------------------------------------------------------


def test_own_executor_write_with_its_real_generation_still_matches(ops_store):
    """The row's OWN executor - the one whose captured generation still
    matches the row - must still be able to write. A fix that fences
    EVERY write (or that drops the generation from the write) would break
    the ordinary completion path."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _row(store, "i169-own", 1)

    operations.complete_inline(_inline_ctx(cfg, "i169-own", 1), {"ok": True, "status": "done"})

    row = store.op_get("i169-own")
    assert row.status == statestore.OP_COMPLETED, (
        "issue #169: the row's OWN executor (its captured generation still "
        f"matches) must still be able to complete the row: {row.as_dict()}"
    )


def test_post_body_terminal_still_completes_the_own_generation_row(ops_store, admission_env):
    """The row's OWN executor - the one whose captured generation still
    matches the row - must still be able to complete the row through the
    post-body terminal. A fix that dropped the generation from that write
    (or that made the terminal never land) would break the ordinary
    completion path."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _row(store, "i169-post-own", 1)

    _run_body_isolated(
        cfg,
        "i169-post-own",
        OP_TOOL,
        lambda **kwargs: {"ok": True, "status": "created"},
        {"vm_name": "i169-vm"},
        "agent-a",
        store,
        threading.Event(),
        generation=1,
    )

    row = store.op_get("i169-post-own")
    assert row.status == statestore.OP_COMPLETED, (
        "issue #169: the row's OWN executor (its captured generation still "
        f"matches) must still be able to complete the row through the "
        f"post-body terminal: {row.as_dict()}"
    )


def test_fail_inline_still_refuses_a_fenced_legacy_row(ops_store):
    """The already fail-closed inline sibling (`fail_inline`, converted in
    PR #166 wave 6) must keep refusing a fenced legacy row."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _fenced_legacy_row(store, "i169-fail")

    operations.fail_inline(_inline_ctx(cfg, "i169-fail", 0), RuntimeError("interrupted"))

    row = store.op_get("i169-fail")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169: the already fail-closed inline failure arm must keep "
        f"refusing a fenced legacy row: {row.as_dict()}"
    )


def test_busy_inline_still_refuses_a_fenced_legacy_row(ops_store):
    """The already fail-closed inline sibling (`busy_inline`) must keep
    refusing a fenced legacy row."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _fenced_legacy_row(store, "i169-busy")

    operations.busy_inline(_inline_ctx(cfg, "i169-busy", 0), OP_TOOL)

    row = store.op_get("i169-busy")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169: the already fail-closed inline busy arm must keep "
        f"refusing a fenced legacy row: {row.as_dict()}"
    )


def test_execute_body_pre_body_arm_still_refuses_a_fenced_row(ops_store, admission_env, monkeypatch):
    """_execute_body's already fail-closed pre-body arm (the pre-send commit
    failure) must keep refusing a row whose authority moved."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _fenced_legacy_row(store, "i169-prebody")

    def _boom(_cfg):
        raise RuntimeError("the pre-send commit failed")

    monkeypatch.setattr(operations, "commit_send_intent", _boom)
    _run_body_isolated(
        cfg,
        "i169-prebody",
        OP_TOOL,
        lambda **kwargs: {"ok": True},
        {"vm_name": "i169-vm"},
        "agent-a",
        store,
        threading.Event(),
        generation=0,
    )

    row = store.op_get("i169-prebody")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169: _execute_body's already fail-closed pre-body arm must "
        f"keep refusing a fenced row: {row.as_dict()}"
    )


def test_inline_reconcile_wrapper_still_refuses_a_fenced_legacy_row(ops_store):
    """The inline reconcile wrapper already passes the fail-closed
    `int(... or 0)` form, so it must keep refusing a fenced legacy row."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _fenced_legacy_row(store, "i169-wrap")

    operations.reconcile_interrupted_commit(_inline_ctx(cfg, "i169-wrap", 0), RuntimeError("interrupted"))

    row = store.op_get("i169-wrap")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169: the already fail-closed inline reconcile wrapper must "
        f"keep refusing a fenced legacy row: {row.as_dict()}"
    )
