"""Supplemental regression coverage for PR #179 guest fencing feedback."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from hyperv_mcp import leases, networkfault, statestore, vmlocks
from hyperv_mcp.config import Config

VM_UPPER = "E953C649-1234-5678-9ABC-DEF012345678"
VM_LOWER = VM_UPPER.lower()
GUEST_UPPER = f"windivert:guest:{VM_UPPER}"
GUEST_LOWER = f"windivert:guest:{VM_LOWER}"
FAULT_OWNER = "h06c-fault"
LIFECYCLE_OWNER = "h06c-lifecycle"
TEMPLATE_UPPER = "guest-upper"
TEMPLATE_LOWER = "guest-lower"


class _Clock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now


def _cfg(tmp_path: Path, db_name: str = "state.db") -> Config:
    cfg = Config(allowed_vm_patterns=["*"], state_db_path=str(tmp_path / db_name))
    cfg.destructive.require_confirm = True
    cfg.destructive.network_fault = True
    return cfg


def _store(monkeypatch: pytest.MonkeyPatch, cfg: Config, clock: _Clock | None = None) -> statestore.Store:
    statestore.open(cfg.state_db_path).close()
    store = statestore.Store(cfg.state_db_path, clock=clock)
    monkeypatch.setattr(statestore, "store_for", lambda *_args, **_kwargs: store)
    return store


class _GuestAgent:
    def __init__(self) -> None:
        self.installed: dict[str, int] = {}

    def attestation(self) -> dict[str, Any]:
        return {"verified": True, "admin": True,
                "version": networkfault.WinDivertBackend.REQUIRED_VERSION}

    def apply_filter(self, *, template_id: str, generation: int, fixture_id: str) -> dict[str, Any]:
        self.installed[template_id] = generation
        return {"installed": True, "generation": generation}

    def read_filter(self, *, template_id: str, generation: int, ttl_s: int = 60) -> dict[str, Any]:
        installed_generation = self.installed.get(template_id)
        return {"installed": installed_generation is not None,
                "generation": installed_generation,
                "pass_through": installed_generation is None}

    def clear_filter(self, *, template_id: str, generation: int, fixture_id: str = "") -> dict[str, Any]:
        self.installed.pop(template_id, None)
        return {"installed": False, "generation": generation}


def _service(cfg: Config, templates: dict[str, str], *, agent: _GuestAgent | None = None):
    cfg.network_fault.windivert_templates = {
        template_id: {"guest_id": guest_id, "fixture_id": f"fixture-{template_id}",
                      "bounded": True, "approved": True, "shared_guest": False}
        for template_id, guest_id in templates.items()
    }
    guest_agent = agent or _GuestAgent()
    backend = networkfault.WinDivertBackend(
        agent=guest_agent,
        templates={template_id: networkfault.WinDivertTemplate(
            template_id=template_id, guest_id=guest_id,
            fixture_id=f"fixture-{template_id}", bounded=True, approved=True,
            shared_guest=False)
            for template_id, guest_id in templates.items()},
    )
    return networkfault.NetworkFaultService(cfg, backends={"windivert": backend}), guest_agent


def _request(template_id: str = TEMPLATE_UPPER) -> networkfault.FaultRequest:
    return networkfault.FaultRequest(
        backend_id="windivert", vm_key="", owner=FAULT_OWNER,
        desired={"template_id": template_id}, confirm=True, ttl_s=60)


def _seed_profile(
    store: statestore.Store, path_key: str, state: str, template_id: str,
    *, owner: str = FAULT_OWNER,
) -> None:
    claim = store.profile_claim_path(
        "windivert", path_key, owner=owner, acknowledge=False,
        expected_generation=None, purpose="apply", vm_key="", ttl_s=60)
    store.profile_finalize(
        claim["profile_id"], claim["claim_id"], claim["generation"], state,
        desired={"template_id": template_id}, baseline={"pass_through": True},
        effective={"state": state}, expires_at=store.now() + 60, quarantine=False)


def _seed_guest_agent(agent: _GuestAgent, template_id: str, generation: int = 1) -> None:
    agent.installed[template_id] = generation


def test_clear_prefers_single_live_guest_profile_over_cleared_case_sibling(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg, _Clock())
    service, agent = _service(cfg, {TEMPLATE_UPPER: VM_UPPER})
    _seed_profile(store, GUEST_UPPER, networkfault.STATE_APPLIED, TEMPLATE_UPPER)
    _seed_profile(store, GUEST_LOWER, networkfault.STATE_CLEARED, TEMPLATE_UPPER)
    _seed_guest_agent(agent, TEMPLATE_UPPER)

    cleared = service.clear(
        backend_id="windivert", path_key=GUEST_LOWER, owner=FAULT_OWNER,
        generation=1, confirm=True)

    assert cleared.path_key == GUEST_UPPER
    assert store.profile_by_path("windivert", GUEST_UPPER)["state"] == "cleared"
    assert len(store.profile_list(backend_id="windivert")) == 2


def test_reconcile_prefers_single_live_guest_profile_over_cleared_case_sibling(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg, _Clock())
    service, agent = _service(cfg, {TEMPLATE_UPPER: VM_UPPER})
    _seed_profile(store, GUEST_UPPER, networkfault.STATE_APPLIED, TEMPLATE_UPPER)
    _seed_profile(store, GUEST_LOWER, networkfault.STATE_CLEARED, TEMPLATE_UPPER)
    _seed_guest_agent(agent, TEMPLATE_UPPER)

    reconciled = service.reconcile_profile(backend_id="windivert", path_key=GUEST_LOWER)

    assert reconciled is not None
    assert reconciled.path_key == GUEST_UPPER
    assert reconciled.state == networkfault.STATE_APPLIED
    assert len(store.profile_list(backend_id="windivert")) == 2


def test_clear_still_refuses_two_live_case_variant_guest_profiles(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg, _Clock())
    service, _agent = _service(cfg, {TEMPLATE_UPPER: VM_UPPER})
    _seed_profile(store, GUEST_UPPER, networkfault.STATE_APPLIED, TEMPLATE_UPPER)
    _seed_profile(store, GUEST_LOWER, networkfault.STATE_APPLIED, TEMPLATE_UPPER)

    with pytest.raises(networkfault.NetworkFaultConflict) as refused:
        service.clear(
            backend_id="windivert", path_key=GUEST_LOWER, owner=FAULT_OWNER,
            generation=1, confirm=True)

    assert refused.value.reason == "conflict"
    assert all(row["state"] == "applied" for row in store.profile_list(backend_id="windivert"))


def test_distinct_guest_identity_keeps_profile_and_lease_rows_separate(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg, _Clock())
    service, _agent = _service(cfg, {
        TEMPLATE_UPPER: VM_UPPER,
        TEMPLATE_LOWER: "a1111111-1234-5678-9abc-def012345678",
    })
    guest_b = "a1111111-1234-5678-9abc-def012345678"
    path_b = f"windivert:guest:{guest_b}"
    _seed_profile(store, GUEST_UPPER, networkfault.STATE_APPLIED, TEMPLATE_UPPER)
    row_a_before = store.profile_by_path("windivert", GUEST_UPPER)
    assert row_a_before is not None
    original_acquire = leases.acquire
    acquired_keys: list[str] = []

    def _spy_acquire(cfg_, vm_key, wanted, owner, **kwargs):
        acquired_keys.append(str(vm_key))
        return original_acquire(cfg_, vm_key, wanted, owner, **kwargs)

    monkeypatch.setattr(leases, "acquire", _spy_acquire)
    profile_b = service.apply(_request(TEMPLATE_LOWER))
    assert profile_b.path_key == path_b
    assert acquired_keys[-1] == path_b
    cleared_b = service.clear(
        backend_id="windivert", path_key=path_b, owner=FAULT_OWNER,
        generation=profile_b.generation, confirm=True)

    assert cleared_b.path_key == path_b
    assert acquired_keys == [path_b, path_b]
    assert store.profile_by_path("windivert", GUEST_UPPER) == row_a_before
    row_b_after = store.profile_by_path("windivert", path_b)
    assert row_b_after is not None and row_b_after["state"] == "cleared"
    assert len(store.profile_list(backend_id="windivert")) == 2


def test_listener_key_with_guest_marker_does_not_fence_owner_vm(tmp_path, monkeypatch):
    guest_marker_path = f"toxiproxy:listener:proxy-id:guest:{VM_LOWER}"

    fault_first_cfg = _cfg(tmp_path, "fault-first.db")
    _store(monkeypatch, fault_first_cfg)
    fault_lease = leases.acquire(fault_first_cfg, guest_marker_path, ["network_fault"], FAULT_OWNER)
    lifecycle = leases.acquire(fault_first_cfg, VM_LOWER, ["lifecycle"], LIFECYCLE_OWNER)
    assert fault_lease and lifecycle

    lifecycle_first_cfg = _cfg(tmp_path, "lifecycle-first.db")
    _store(monkeypatch, lifecycle_first_cfg)
    lifecycle_first = leases.acquire(
        lifecycle_first_cfg, VM_LOWER, ["lifecycle"], LIFECYCLE_OWNER)
    fault_second = leases.acquire(
        lifecycle_first_cfg, guest_marker_path, ["network_fault"], FAULT_OWNER)
    assert lifecycle_first and fault_second


def test_guest_fault_call_row_conflicts_with_lifecycle_call_row_only(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg, _Clock())
    live_before = store.lease_rows_live("", store.now(), None)
    assert not any(row[10] == statestore.LEASE_KIND_EXPLICIT for row in live_before)
    assert store.lease_candidates_by_scope("network_fault", store.now(), None) == []
    row_key, _ttl = leases.begin_call_row(
        cfg, VM_LOWER, "lifecycle", True, LIFECYCLE_OWNER,
        lease_id="h06c-lifecycle-call")
    guest_path = f"windivert:guest:{VM_UPPER}"

    # The error shape does not expose blocking-row identity. Prove no explicit
    # lease masks the lifecycle CALL row, then accept the API's conflict classes.
    live_before = store.lease_rows_live("", store.now(), None)
    assert len(live_before) == 1 and live_before[0][10] == statestore.LEASE_KIND_CALL
    assert live_before[0][2] == VM_LOWER and live_before[0][4] == "lifecycle"
    assert store.lease_candidates_by_scope("network_fault", store.now(), None) == []
    with pytest.raises((leases.LeaseConflict, vmlocks.VMBusy)):
        leases.begin_call_row(cfg, guest_path, "network_fault", False, FAULT_OWNER)

    leases.end_call_row(cfg, row_key)
    retry_key, _ttl = leases.begin_call_row(
        cfg, guest_path, "network_fault", False, FAULT_OWNER)
    assert retry_key
    leases.end_call_row(cfg, retry_key)


def test_reverse_arm_released_fault_row_unblocks_lifecycle_call_row(tmp_path, monkeypatch):
    """cubic 4896964830's reverse arm: the lifecycle CALL row is refused while
    a guest fault row is live and SUCCEEDS once that fault row is released —
    proving the refusal was caused by the fault row, not an unrelated blocker.
    The frozen h06 positive control covers the explicit-lease arm only."""
    # Arm A — fault CALL row blocks the lifecycle call row.
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg, _Clock())
    guest_path = f"windivert:guest:{VM_UPPER}"
    fault_key, _fault_ttl = leases.begin_call_row(
        cfg, guest_path, "network_fault", False, FAULT_OWNER)
    live = store.lease_rows_live("", store.now(), None)
    assert len(live) == 1 and live[0][10] == statestore.LEASE_KIND_CALL
    assert store.lease_candidates_by_scope("network_fault", store.now(), None) != []
    with pytest.raises((leases.LeaseConflict, vmlocks.VMBusy)):
        leases.begin_call_row(cfg, VM_LOWER, "lifecycle", True, LIFECYCLE_OWNER)
    leases.end_call_row(cfg, fault_key)
    lifecycle_key, _life_ttl = leases.begin_call_row(
        cfg, VM_LOWER, "lifecycle", True, LIFECYCLE_OWNER)
    assert lifecycle_key
    leases.end_call_row(cfg, lifecycle_key)

    # Arm B — fault LEASE (the explicit arm cubic named) blocks the same way.
    cfg_b = _cfg(tmp_path, "lease-arm.db")
    _store(monkeypatch, cfg_b, _Clock())
    fault_lease = leases.acquire(cfg_b, guest_path, ["network_fault"], FAULT_OWNER)
    assert fault_lease
    with pytest.raises((leases.LeaseConflict, vmlocks.VMBusy)):
        leases.begin_call_row(cfg_b, VM_LOWER, "lifecycle", True, LIFECYCLE_OWNER)
    leases.release(cfg_b, fault_lease[0].lease_id, FAULT_OWNER)
    lifecycle_key_b, _life_b = leases.begin_call_row(
        cfg_b, VM_LOWER, "lifecycle", True, LIFECYCLE_OWNER)
    assert lifecycle_key_b
    leases.end_call_row(cfg_b, lifecycle_key_b)
