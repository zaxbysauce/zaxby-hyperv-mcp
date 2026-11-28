"""Issue #169 AC1 (amendment wave 5, RR-5) - the ``_safe_transition`` None feed.

The hole this file closes
-------------------------
``statestore.op_transition`` builds its ownership predicate as
``" AND generation = ?" if generation is not None else ""``
(``statestore.py:1326``): a ``generation=None`` means NO predicate, so the
UPDATE lands on whichever executor owns the row.

``operations._safe_transition`` is the helper every terminal write of the
runner goes through. Its ``generation`` parameter is ``int | None = None`` -
the DEFAULT is ``None`` - and at the BASE commit it forwarded the value to
``store.op_transition`` VERBATIM, so a ``None`` that reached the helper at
runtime reached the store as ``None``: the write carried no ownership
predicate and landed on a row a replacement executor had already fenced
(``store.op_fence``, generation 0 -> 1).

Why the frozen set could not see it
-----------------------------------
No frozen check fed a ``None`` into ``_safe_transition`` DIRECTLY: the
existing behavioural check for this helper drives it through the post-body
callers, and those callers now pass INTEGERS. A wrong fix that only
TIGHTENS the annotation (``generation: int = 0``) and leaves the store feed
un-coerced (``generation=generation``) therefore passes every frozen check:
Python does not enforce annotations, so the runtime ``None`` still lands on
the fenced row. These checks pin the RUNTIME behaviour, not the signature.

DISCRIMINATING checks (RED at base, GREEN after a correct fix):

  test_a_none_generation_fed_to_safe_transition_never_lands_on_a_fenced_row
      a literal ``None`` fed to ``_safe_transition`` against a row fenced
      0 -> 1 must NOT move the row's status (the normal arm), and must not
      publish a terminal event for it.

  test_a_none_generation_fed_to_safe_transition_pre_body_never_lands_on_a_fenced_row
      the same on the PRE-BODY arm (``pre_body_terminal=True``): the status
      must not move, the newer executor's durable send mark must survive (a
      pre-body terminal clears the mark when it lands), and no terminal
      event may be published.

PRESERVING checks (GREEN at base AND GREEN after a correct fix):

  test_a_none_generation_fed_to_safe_transition_still_lands_on_an_unfenced_row
      a ``None`` fed to ``_safe_transition`` on an UNFENCED generation-0 row
      still lands: the row's status moves to the terminal. This is the
      preserved behaviour at base and the property a correct fix keeps.

  test_safe_transition_with_the_rows_own_real_generation_still_lands
      the row's OWN executor - called with the row's REAL generation (a row
      fenced to N >= 1, called with generation=N) - must still be able to
      move the row.

What HEAD does with a ``None`` on an UNFENCED generation-0 row (and why that
is the preserved behaviour at base)
---------------------------------------------------------------------------
At HEAD ``_safe_transition`` coerces at the STORE FEED
(``generation=int(generation or 0)``), so a runtime ``None`` becomes a real
``0``: the store's ownership predicate ``AND generation = 0`` is present and
it MATCHES a row that is still at generation 0 - the write LANDS and the
row's status moves to the terminal.

At BASE the feed was verbatim, so the same ``None`` meant "no ownership
predicate" and the write landed as well - on a row nobody else owned. The
OBSERVABLE outcome on the unfenced row is therefore IDENTICAL at base and at
head (the write lands); only the fenced case differs, and that difference
is the defect. The preserved property is therefore exactly "a ``None``-fed
write still lands on the unfenced generation-0 row its own executor owns" -
which is what kills a fix that refuses ``None`` outright, that coerces
``None`` to a value that matches nothing, or that stops the write.

What is faked: nothing beyond the module's own seams - a REAL temp SQLite
store (``statestore.open``), REAL ``statestore.OpRow`` rows, the shipped
``operations._safe_transition`` driven directly, and a read-back of the row
through ``store.op_get``. The only seam is an OBSERVATION probe on
``store.op_transition`` that records the generation the helper actually fed
the store and then calls the shipped method through - the transition itself
is never faked, and the recorded feed is DIAGNOSTIC ONLY (it names the cause
of a failure; it is not an extra criterion). No Hyper-V, no PowerShell, no
network.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from hyperv_mcp import operations, statestore
from hyperv_mcp.config import Config

OP_TOOL = "hyperv_checkpoint_create"
AGENT = "agent-a"
_TREE_SRC = (Path(__file__).resolve().parents[2] / "src" / "hyperv_mcp").resolve()

#: The terminal events an op row's own lifecycle publishes.
_TERMINAL_KINDS = ("op.completed", "op.failed", "op.cancelled")

#: The durable send mark a pre-body terminal CLEARS when its write lands.
_SEND_MARK = "possibly_sent"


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
def ops_store(tmp_path):
    """A real per-test Store, closed on teardown (the Windows file-lock
    teardown hazard)."""
    store = statestore.open(str(tmp_path / "i169-safe-transition.db"))
    yield store
    store.close()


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


def _transition_probe(store: statestore.Store) -> list[dict]:
    """Record every ``op_transition`` call made on this store.

    An OBSERVATION seam only, and DIAGNOSTIC ONLY: the record is appended
    BEFORE the shipped method is called through, so a recorded entry names
    the generation the helper actually fed the write - the CAUSE of a
    failure. The transition itself is the shipped store code, called
    through with the helper's own arguments; the recorded feed is never an
    extra pass/fail criterion of its own.
    """
    calls: list[dict] = []
    original = store.op_transition

    def probe(*args, **kwargs):
        # An ABSENT keyword is recorded as None too: the store's own default
        # for `generation` is None, and a None means "no ownership
        # predicate" - the very fail-open feed this file is about.
        calls.append({"generation": kwargs.get("generation")})
        return original(*args, **kwargs)

    store.op_transition = probe  # the instance attribute shadows the bound method
    return calls


def _terminal_events(store: statestore.Store, op_id: str) -> list[str]:
    """The REAL terminal event kinds published for `op_id` (read back from
    the event log, never from a patched ``emit``)."""
    return [
        str(event.get("kind"))
        for event in store.events_after(AGENT, 0)
        if str(event.get("ref_id")) == op_id and str(event.get("kind")) in _TERMINAL_KINDS
    ]


def _feed_none(
    store: statestore.Store,
    cfg: Config,
    op_id: str,
    to_status: str,
    kind: str,
    *,
    pre_body_terminal: bool = False,
) -> None:
    """Feed a literal ``None`` generation to the shipped ``_safe_transition``."""
    operations._safe_transition(
        store,
        op_id,
        to_status,
        AGENT,
        cfg,
        kind,
        generation=None,
        pre_body_terminal=pre_body_terminal,
    )


# ---------------------------------------------------------------------------
# DISCRIMINATING - a runtime None must never land on a fenced row
# ---------------------------------------------------------------------------


def test_a_none_generation_fed_to_safe_transition_never_lands_on_a_fenced_row(ops_store):
    """A literal ``None`` fed to ``operations._safe_transition`` must NOT
    terminalize a row a newer executor owns (the NORMAL arm).

    RED at base: the helper forwarded the ``None`` VERBATIM, the store read
    it as "no ownership predicate", and the write landed on the fenced row
    (the status left ``working`` and a terminal event was published for it).
    GREEN after a correct fix: the feed carries a real generation, the
    ownership predicate is present, and the fenced row is refused.

    A fix that only tightens the ANNOTATION (``generation: int = 0``) and
    leaves the feed un-coerced still lets the ``None`` through - Python does
    not enforce annotations - so this check pins the RUNTIME behaviour."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _fenced_legacy_row(store, "i169-st-none-fenced")
    calls = _transition_probe(store)

    _feed_none(store, cfg, "i169-st-none-fenced", statestore.OP_COMPLETED, "op.completed")

    row = store.op_get("i169-st-none-fenced")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169 (the _safe_transition store feed): a literal None "
        "generation LANDED on a row a newer executor owns - the write "
        "carried no ownership predicate, so the stale executor terminalized "
        f"the replacement executor's row: {row.as_dict()} feed={calls}"
    )
    kinds = _terminal_events(store, "i169-st-none-fenced")
    assert not kinds, (
        "issue #169 (the _safe_transition store feed): the stale executor's "
        "None-fed write LANDED and published a terminal event against a row "
        f"a newer executor owns: {kinds} - the event must follow the "
        "transition, and the transition must be refused"
    )


def test_a_none_generation_fed_to_safe_transition_pre_body_never_lands_on_a_fenced_row(
    ops_store,
):
    """The PRE-BODY arm of the same property: a literal ``None`` fed to
    ``operations._safe_transition`` with ``pre_body_terminal=True`` must not
    move a row a newer executor owns, must not clear that executor's durable
    send mark, and must not publish a terminal event.

    RED at base: the ``None`` dropped the ownership predicate, the write
    landed, the pre-body terminal cleared the newer executor's send mark (a
    pre-body terminal clears it when it lands) and the terminal event was
    published. GREEN after a correct fix: the feed carries a real
    generation, the predicate refuses the fenced row, and neither the
    status, nor the mark, nor the event log moves."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _fenced_legacy_row(store, "i169-st-none-prebody")
    # the replacement executor's row carries a durable send mark
    assert store.op_mark_send("i169-st-none-prebody", 1), "the send mark did not land"
    calls = _transition_probe(store)

    _feed_none(
        store,
        cfg,
        "i169-st-none-prebody",
        statestore.OP_FAILED,
        "op.failed",
        pre_body_terminal=True,
    )

    row = store.op_get("i169-st-none-prebody")
    assert row.status == statestore.OP_WORKING and row.generation == 1, (
        "issue #169 (the _safe_transition store feed, pre-body arm): a literal "
        "None generation LANDED on a row a newer executor owns - the write "
        "carried no ownership predicate, so the stale executor's pre-body "
        f"terminal closed the replacement executor's row: {row.as_dict()} "
        f"feed={calls}"
    )
    assert row.send_state == _SEND_MARK, (
        "issue #169 (the _safe_transition store feed, pre-body arm): the "
        "stale executor's pre-body terminal CLEARED the newer executor's "
        f"durable send mark (the write landed): {row.as_dict()}"
    )
    kinds = _terminal_events(store, "i169-st-none-prebody")
    assert not kinds, (
        "issue #169 (the _safe_transition store feed, pre-body arm): the "
        "stale executor's None-fed pre-body write LANDED and published a "
        f"terminal event against a row a newer executor owns: {kinds} - the "
        "event must follow the transition, and the transition must be refused"
    )


# ---------------------------------------------------------------------------
# PRESERVING - the legitimate writes must still land
# ---------------------------------------------------------------------------


def test_a_none_generation_fed_to_safe_transition_still_lands_on_an_unfenced_row(ops_store):
    """A ``None`` fed to ``operations._safe_transition`` on an UNFENCED
    generation-0 row must STILL LAND: the row's status moves to the terminal.

    WHAT HEAD DOES, PRECISELY: at HEAD the helper coerces the feed at the
    store boundary (``int(generation or 0)``), so the runtime ``None``
    becomes a real ``0``; the store's ownership predicate
    ``AND generation = 0`` is then PRESENT and it MATCHES a row that is
    still at generation 0 - the write lands.

    WHY THIS IS THE PRESERVED BEHAVIOUR AT BASE: at base the feed was
    forwarded verbatim, so the same ``None`` meant "no ownership predicate"
    and the write landed as well - on a row nobody else owned. The
    observable outcome on the UNFENCED row is identical at base and at
    head; only the FENCED case differs, and that difference is the defect.
    So the property to preserve is exactly "a ``None``-fed write still lands
    on the unfenced generation-0 row its own executor owns".

    This is what kills a fix that refuses a ``None`` outright, that coerces
    it to a value matching nothing, or that stops the write."""
    store = ops_store
    cfg = Config(unrestricted=True)
    _unfenced_legacy_row(store, "i169-st-none-unfenced")
    calls = _transition_probe(store)

    _feed_none(store, cfg, "i169-st-none-unfenced", statestore.OP_COMPLETED, "op.completed")

    row = store.op_get("i169-st-none-unfenced")
    assert row.status == statestore.OP_COMPLETED and row.generation == 0, (
        "issue #169 (the _safe_transition None feed on an UNFENCED row): a "
        "None generation must still complete the row its own executor owns - "
        "a real 0 predicate MATCHES generation 0, so refusing the None (or "
        "coercing it to a value that matches nothing) breaks the legitimate "
        f"legacy completion path: {row.as_dict()} feed={calls}"
    )


def test_safe_transition_with_the_rows_own_real_generation_still_lands(ops_store):
    """The row's OWN executor - called with the row's REAL generation - must
    still be able to move the row.

    Two shapes: a row fenced to generation 1 (a replacement executor took
    it) and a row at generation 2. Both are called with their own real
    generation, and both must land - a fix that fences the write too
    eagerly, or that drops the generation from it, breaks the ordinary
    completion path.

    GREEN at base (the base's predicated write matches the row it owns) and
    GREEN after a correct fix (a real generation predicate matches)."""
    store = ops_store
    cfg = Config(unrestricted=True)

    _fenced_legacy_row(store, "i169-st-own-gen1")
    operations._safe_transition(
        store,
        "i169-st-own-gen1",
        statestore.OP_COMPLETED,
        AGENT,
        cfg,
        "op.completed",
        generation=1,
    )
    row = store.op_get("i169-st-own-gen1")
    assert row.status == statestore.OP_COMPLETED and row.generation == 1, (
        "issue #169 (the _safe_transition own-generation write): the row's "
        "OWN executor (its captured generation still matches the row) must "
        f"still be able to complete the row: {row.as_dict()}"
    )

    _row(store, "i169-st-own-gen2", 2)
    operations._safe_transition(
        store,
        "i169-st-own-gen2",
        statestore.OP_COMPLETED,
        AGENT,
        cfg,
        "op.completed",
        generation=2,
    )
    row = store.op_get("i169-st-own-gen2")
    assert row.status == statestore.OP_COMPLETED and row.generation == 2, (
        "issue #169 (the _safe_transition own-generation write): a row at "
        "generation 2 must still complete for the executor that owns it - a "
        f"fix that fences the write too eagerly breaks it: {row.as_dict()}"
    )
