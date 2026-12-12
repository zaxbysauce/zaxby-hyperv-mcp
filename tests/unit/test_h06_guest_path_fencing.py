"""Issue #178 acceptance checks (AC5-AC7, frozen as C4-C6) — guest-scoped
network-fault path keys are lifecycle-fenced like VM-scoped keys, under the
capability's in-flight contract (README: an applied profile alone does not
block lifecycle work; only an in-flight fault call holding its path lease
does — networkfault.py releases the path lease when the call completes).

Contract basis: the round-1 plan-critic (PC-1) proved the issue's Summary
premise false against the shipped code, and the cross-model adjudication ruled
that the issue's operative sentence ("the same lifecycle fencing the VM-scoped
paths already have") selects parity. AC1/AC3 are restated to in-flight
semantics; the issue body's lifetime wording stays on the venue with the
ruling attached.

RED at base (the frozen test file, materialized into the disposable base
worktree by the runner's --frozen-copy, fails at its first refusal assertion
per node). The mutant battery (the trace's ``repro/battery-mutants.sh``)
requires this file to kill M1-M5 by the leg mapping recorded in the trace's
fix plan (05 r5, ## Part A): M1 ← C4's explicit-lease reverse leg, M2 ← C5's
direct-acquire forward leg, M3 ← C4's call-row reverse leg, M4 ← C5's
call-row forward leg, M5 ← C5's apply-gate refusal-point pin.

What is faked: the destructive-policy switch (a plain dataclass field), the
backend seam (a fake guest backend with WinDivert's path-key shape), and TIME
(an injected clock on the durable store). The lease machinery is the repo's
OWN. No time.sleep, no PowerShell, no network, no Hyper-V host.
"""

from __future__ import annotations

import dataclasses

from hyperv_mcp import leases, networkfault, statestore
from hyperv_mcp.config import Config, DestructivePolicy

VM = "e953c649-1234-5678-9abc-def012345678"
LIFECYCLE_HOLDER = "agent-lifecycle"
FAULT_OWNER = "agent-fault"
GUEST_PATH_KEY = "windivert:guest:e953c649-1234-5678-9abc-def012345678"


class _Clock:
    """Deterministic wall clock for ``statestore.Store(path, clock=...)``."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


class FakeGuestBackend:
    """WinDivert-shaped guest backend: the key carries no ``:vm:`` marker.
    Tracks its effective state so apply()'s prior-generation verification
    (readback after clear) sees the real transition, as the h05 fake does."""

    backend_id = "fakeguest"
    path_kind = "guest"

    def __init__(self) -> None:
        self.effective: dict = {"state": "cleared"}

    def validate(self, desired, *, request):
        template_id = desired.get("template_id")
        if not isinstance(template_id, str) or not template_id:
            raise networkfault.NetworkFaultInvalid(
                "template_id required", reason="invalid_bounds")
        return networkfault.ValidatedProfile(
            desired={"template_id": template_id},
            path_key=GUEST_PATH_KEY, shared=False)

    def baseline(self, desired, *, request, path_key):
        return {"state": "cleared"}

    def apply(self, desired, *, request, path_key, generation):
        self.effective = {"state": "applied",
                          "template_id": desired.get("template_id")}
        return dict(self.effective)

    def readback(self, desired, *, request, path_key, generation, baseline=None):
        return dict(self.effective)

    def clear(self, desired, *, request, path_key, generation):
        self.effective = {"state": "cleared"}
        return dict(self.effective)


def _cfg(tmp_path, *, network_fault: bool = True) -> Config:
    cfg = Config(
        allowed_vm_patterns=["*"],
        state_db_path=str(tmp_path / "state.db"),
    )
    cfg.destructive.require_confirm = True
    cfg.destructive.network_fault = network_fault
    return cfg


def _clock_store(monkeypatch, cfg: Config, clock: _Clock) -> statestore.Store:
    statestore.open(cfg.state_db_path).close()
    store = statestore.Store(cfg.state_db_path, clock=clock)
    monkeypatch.setattr(statestore, "store_for", lambda c, environ=None: store)
    return store


def _guest_apply(service, owner=FAULT_OWNER, acknowledge=False):
    return service.apply(networkfault.FaultRequest(
        backend_id="fakeguest", vm_key="", owner=owner,
        desired={"template_id": "t1"}, confirm=True,
        acknowledge=acknowledge))


def test_lifecycle_refuses_live_guest_fault(tmp_path, monkeypatch):
    """AC5 — while a guest-scoped fault call HOLDS ITS PATH LEASE, lifecycle
    work on the VM the guest_id names is refused: the explicit-lease reverse
    arm AND the call-row reverse arm both fire, and a positive control proves
    the refusals were caused by that fault row."""
    assert "network_fault" in leases.SCOPES
    assert "network_fault" in {
        f.name for f in dataclasses.fields(DestructivePolicy)}
    cfg = _cfg(tmp_path)
    clock = _Clock()
    store = _clock_store(monkeypatch, cfg, clock)
    service = networkfault.NetworkFaultService(
        cfg, backends={FakeGuestBackend.backend_id: FakeGuestBackend()})

    # (1) Explicit-lease reverse arm (M1's kill leg): hold the guest path
    #     lease directly (the same transient state apply() holds mid-call),
    #     then a lifecycle acquire on the guest's VM is refused.
    fault_lease = leases.acquire(
        cfg, GUEST_PATH_KEY, ["network_fault"], FAULT_OWNER)
    live = store.lease_candidates_by_scope("network_fault", clock(), "")
    assert any(str(row[2]) == GUEST_PATH_KEY for row in live), (
        "AC5: the guest fault path lease row must be live in the store")
    try:
        leases.acquire(cfg, VM, ["lifecycle"], LIFECYCLE_HOLDER)
    except leases.LeaseConflict:
        pass
    else:
        raise AssertionError(
            "AC5: the lifecycle lease must be refused while a guest-scoped "
            "fault call holds its path lease")

    # (2) Call-row reverse arm (M3's kill leg): a lifecycle call row on the
    #     guest's VM is refused too.
    try:
        leases.begin_call_row(cfg, VM, "lifecycle", False, LIFECYCLE_HOLDER)
    except leases.LeaseConflict:
        pass
    else:
        raise AssertionError(
            "AC5: the lifecycle call row must be refused while a guest-scoped "
            "fault call holds its path lease")

    # (3) Positive control: release the fault lease (what apply()'s finally
    #     does when the call completes) — lifecycle work succeeds again, so
    #     the refusals above were caused by THIS row.
    leases.release(cfg, fault_lease[0].lease_id, FAULT_OWNER)
    live_after = store.lease_candidates_by_scope("network_fault", clock(), "")
    assert not any(str(row[2]) == GUEST_PATH_KEY for row in live_after), (
        "AC5: the guest fault lease row must be gone after release")
    lifecycle_positive = leases.acquire(cfg, VM, ["lifecycle"], LIFECYCLE_HOLDER)
    # Release it again: leg (4)'s permitted apply requires no lifecycle row
    # (the A2 gate would otherwise refuse it for the very reason leg (1)
    # pins) — the release is part of the positive-control chain.
    leases.release(cfg, lifecycle_positive[0].lease_id, LIFECYCLE_HOLDER)

    # (4) In-flight bound: the end-to-end apply completes and releases its
    #     path lease — an applied profile does not fence (parity contract).
    applied = _guest_apply(service)
    assert applied.path_key == GUEST_PATH_KEY
    live_post = store.lease_candidates_by_scope("network_fault", clock(), "")
    assert not any(str(row[2]) == GUEST_PATH_KEY for row in live_post), (
        "AC5: the path lease must be released when the apply call completes "
        "(in-flight contract)")


def test_guest_fault_apply_refuses_under_lifecycle_lease(
        tmp_path, monkeypatch):
    """AC6 — a held lifecycle lease blocks a guest-scoped fault at BOTH fence
    points: the lease-layer forward arm refuses a direct acquire, the apply
    gate refuses the end-to-end apply before any lease attempt or durable
    write, and the call-row forward arm refuses a fault call row. Each leg is
    pinned so its arm's mutant is attributable (M2, M5, M4)."""
    cfg = _cfg(tmp_path)
    store = _clock_store(monkeypatch, cfg, _Clock())
    service = networkfault.NetworkFaultService(
        cfg, backends={FakeGuestBackend.backend_id: FakeGuestBackend()})

    leases.acquire(cfg, VM, ["lifecycle"], LIFECYCLE_HOLDER)

    # (1) Lease-layer forward arm, exercised DIRECTLY on the public lease API
    #     (M2's kill leg): a network_fault acquire on the guest key is refused
    #     while a lifecycle lease is held on the VM the guest_id names.
    try:
        leases.acquire(cfg, GUEST_PATH_KEY, ["network_fault"], FAULT_OWNER)
    except leases.LeaseConflict:
        pass
    else:
        raise AssertionError(
            "AC6: a network_fault lease acquire on a guest-scoped path key "
            "must be refused while a lifecycle lease is held on the VM the "
            "guest_id names")

    # (2) Apply gate (M5's kill leg): the end-to-end apply is refused with
    #     reason conflict BEFORE any lease attempt or durable write.
    acquires: list[tuple] = []
    original_acquire = leases.acquire

    def _spy_acquire(cfg_, vm_key, wanted, agent, **kwargs):
        acquires.append((vm_key, tuple(wanted), agent))
        return original_acquire(cfg_, vm_key, wanted, agent, **kwargs)

    monkeypatch.setattr(leases, "acquire", _spy_acquire)
    try:
        service.apply(networkfault.FaultRequest(
            backend_id="fakeguest", vm_key="", owner=FAULT_OWNER,
            desired={"template_id": "t1"}, confirm=True))
    except networkfault.NetworkFaultConflict as exc:
        assert exc.reason == "conflict"
    else:
        raise AssertionError(
            "AC6: the guest-scoped apply must be refused while a lifecycle "
            "lease is held on the VM its guest_id names")
    assert not any(
        vm_key == GUEST_PATH_KEY and "network_fault" in wanted
        for vm_key, wanted, _agent in acquires), (
        "AC6: the refused apply must not attempt the fault path lease — the "
        "apply gate must refuse before any lease acquisition")
    assert store.profile_by_path("fakeguest", GUEST_PATH_KEY) is None, (
        "AC6: the refused apply must not write a durable profile row")

    # (3) Call-row forward arm (M4's kill leg): a network_fault call row on
    #     the guest key is refused under a lifecycle call row.
    monkeypatch.setattr(leases, "acquire", original_acquire)
    row_key, _ttl = leases.begin_call_row(
        cfg, VM, "lifecycle", False, LIFECYCLE_HOLDER)
    try:
        leases.begin_call_row(
            cfg, GUEST_PATH_KEY, "network_fault", False, FAULT_OWNER)
    except leases.LeaseConflict:
        pass
    else:
        raise AssertionError(
            "AC6: a network_fault call row on a guest-scoped path key must "
            "be refused while a lifecycle call row is held on the VM the "
            "guest_id names")
    leases.end_call_row(cfg, row_key)


def test_guest_fencing_releases_on_clear_and_expiry(tmp_path, monkeypatch):
    """AC7 — the guest exclusions are bounded to the fault call's path lease:
    they release on explicit release (apply completion), on ttl expiry, and
    the forward gate lifts with the lifecycle row that caused it. Positive
    controls attribute every refusal to the row that caused it."""
    cfg = _cfg(tmp_path)
    clock = _Clock()
    _clock_store(monkeypatch, cfg, clock)
    service = networkfault.NetworkFaultService(
        cfg, backends={FakeGuestBackend.backend_id: FakeGuestBackend()})

    # Baseline (reverse): guest path lease live → lifecycle refused.
    fault_lease = leases.acquire(
        cfg, GUEST_PATH_KEY, ["network_fault"], FAULT_OWNER)
    try:
        leases.acquire(cfg, VM, ["lifecycle"], LIFECYCLE_HOLDER)
    except leases.LeaseConflict:
        pass
    else:
        raise AssertionError(
            "AC7: baseline leg — the lifecycle lease must be refused while "
            "the guest fault call holds its path lease")

    # (1) Release lifts the exclusion: after the fault lease is released
    #     (what apply()'s finally does), the end-to-end apply completes
    #     cleanly (an applied profile does not fence — parity contract);
    #     leg (2)'s lifecycle lease is taken afterwards for the cause test.
    leases.release(cfg, fault_lease[0].lease_id, FAULT_OWNER)
    _guest_apply(service)
    lifecycle_lease = leases.acquire(cfg, VM, ["lifecycle"], LIFECYCLE_HOLDER)

    # (2) Forward gate lifts with its cause: while leg (1)'s lifecycle lease
    #     is held, an ACKNOWLEDGED takeover apply is still refused (acknowledge
    #     neutralizes the occupied-path gate, so the refusal is caused by the
    #     lifecycle row alone); release it and the acknowledged apply
    #     succeeds — proving the cause.
    try:
        _guest_apply(service, owner="agent-fault-2", acknowledge=True)
    except networkfault.NetworkFaultConflict:
        pass
    else:
        raise AssertionError(
            "AC7: the acknowledged guest apply must be refused while leg "
            "(1)'s lifecycle lease is live")
    leases.release(cfg, lifecycle_lease[0].lease_id, LIFECYCLE_HOLDER)
    _guest_apply(service, owner="agent-fault-2", acknowledge=True)

    # (3) Expiry lifts the exclusion: a fresh guest path lease with a short
    #     ttl expires by the clock; the lifecycle acquire then succeeds
    #     without any explicit release.
    leases.acquire(cfg, GUEST_PATH_KEY, ["network_fault"], FAULT_OWNER,
                   ttl_s=10)
    try:
        leases.acquire(cfg, VM, ["lifecycle"], "agent-lifecycle-2")
    except leases.LeaseConflict:
        pass
    else:
        raise AssertionError(
            "AC7: the lifecycle acquire must be refused while the fresh "
            "guest fault lease is within its ttl")
    clock.advance(11)
    leases.acquire(cfg, VM, ["lifecycle"], "agent-lifecycle-3")
