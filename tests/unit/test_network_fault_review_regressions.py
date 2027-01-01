"""Regression pins for the Phase 4.5 network-fault implementation findings."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from hyperv_mcp import leases, networkfault, statestore
from hyperv_mcp.config import Config

VM = "e953c649-1234-5678-9abc-def012345678"
OWNER = "review-owner"
FORWARD = "client_to_service"


class Clock:
    def __init__(self, now: float = 1_700_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _cfg(tmp_path: Path) -> Config:
    cfg = Config(allowed_vm_patterns=["*"], state_db_path=str(tmp_path / "state.db"))
    cfg.destructive.network_fault = True
    cfg.destructive.require_confirm = True
    return cfg


def _store(monkeypatch: pytest.MonkeyPatch, cfg: Config, clock: Clock | None = None) -> statestore.Store:
    statestore.open(str(cfg.state_db_path)).close()
    store = statestore.Store(str(cfg.state_db_path), clock=clock)
    monkeypatch.setattr(statestore, "store_for", lambda *_args, **_kwargs: store)
    return store


class _Backend:
    path_kind = "guest"

    def __init__(self, state: str = networkfault.STATE_APPLIED) -> None:
        self.state = state
        self.clears: list[int] = []
        self.reads: list[int] = []
        self.fail_clear = False

    def validate(self, desired: dict, *, request: networkfault.FaultRequest) -> networkfault.ValidatedProfile:
        return networkfault.ValidatedProfile(dict(desired), f"fake:guest:{VM}")

    def baseline(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str) -> dict:
        return {"baseline": True}

    def apply(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
        return {"state": networkfault.STATE_APPLIED, "generation": generation}

    def readback(
        self, desired: dict, *, request: networkfault.FaultRequest, path_key: str,
        generation: int, baseline: dict[str, Any] | None = None,
    ) -> dict:
        self.reads.append(generation)
        return {"state": self.state, "generation": generation}

    def clear(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
        self.clears.append(generation)
        if self.fail_clear:
            raise networkfault.NetworkFaultUnknown("clear unavailable", reason="unreachable")
        return {"state": networkfault.STATE_CLEARED, "generation": generation}


class _NativeHost:
    def __init__(self, adapters: dict[str, list[dict[str, Any]]], bandwidth: dict | None = None) -> None:
        self._adapters = adapters
        self.bandwidth = dict(bandwidth or {})
        self.mutations: list[tuple[str, str, int | None]] = []

    def adapters(self, vm_key: str) -> list[dict[str, Any]]:
        return list(self._adapters.get(vm_key, []))

    def read_bandwidth(self, vm_key: str, adapter_id: str) -> dict[str, Any]:
        return {"bits_per_s": self.bandwidth.get((vm_key, adapter_id))}

    def write_bandwidth(self, vm_key: str, adapter_id: str, bits_per_s: int | None) -> None:
        self.mutations.append((vm_key, adapter_id, bits_per_s))
        if bits_per_s is None:
            self.bandwidth.pop((vm_key, adapter_id), None)
        else:
            self.bandwidth[(vm_key, adapter_id)] = bits_per_s


def _native_service(cfg: Config, host: Any, *, shared_vms: tuple[str, ...] = ()) -> tuple[networkfault.NetworkFaultService, networkfault.NativeBandwidthBackend]:
    backend = networkfault.NativeBandwidthBackend(host=host, shared_vms=shared_vms)
    return networkfault.NetworkFaultService(cfg, backends={backend.backend_id: backend}), backend


def _native_request(
        *, vm_key: str = VM, adapter_id: str = "nic-a", owner: str = OWNER,
        acknowledge: bool = False, bits_per_s: int = 100_000) -> networkfault.FaultRequest:
    return networkfault.FaultRequest(
        backend_id=networkfault.NativeBandwidthBackend.backend_id, vm_key=vm_key,
        owner=owner, confirm=True, acknowledge=acknowledge,
        desired={"adapter_id": adapter_id, "bits_per_s": bits_per_s})


def _request() -> networkfault.FaultRequest:
    return networkfault.FaultRequest(
        backend_id="fake", vm_key=VM, owner=OWNER, confirm=True, desired={"template_id": "safe"})


def test_guest_transport_calls_established_guest_execution_seam(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hyperv_mcp import credentials, guestexec

    cfg = _cfg(tmp_path)
    cfg.network_fault.windivert_templates = {
        "safe": {"guest_id": VM, "fixture_id": "fixture-safe", "approved": True, "bounded": True}
    }
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(credentials, "resolve_guest", lambda **_kwargs: object())

    def run_guest(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        return {"ok": True, "exit_code": 0, "stdout": json.dumps({"verified": True, "admin": True, "version": "2.2.0"})}

    monkeypatch.setattr(guestexec, "guest_run_ps", run_guest)
    service = networkfault.build_service(cfg, environ={})
    transport = service.backends["windivert"].agent.transport
    assert transport.call("attestation", {})["verified"] is True
    transport.call("apply_filter", {"template_id": "safe", "fixture_id": "fixture-safe", "generation": 3})
    assert len(calls) == 2
    script = calls[-1]["script"]
    assert "netfault_agent.ps1" in script and "apply_filter" in script
    assert "fixture-safe" in script and "vm_id" in calls[-1]


def test_guest_transport_fail_closed_guard_pins_agent_exit(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """FC-2 M1: the managed guest-agent script must fail closed on a false $?
    or a non-zero exit. Mutant: delete '-not $? -or' at networkfault.py:1448."""
    from hyperv_mcp import credentials, guestexec

    cfg = _cfg(tmp_path)
    cfg.network_fault.windivert_templates = {
        "safe": {"guest_id": VM, "fixture_id": "fixture-safe", "approved": True, "bounded": True}
    }
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(credentials, "resolve_guest", lambda **_kwargs: object())

    def run_guest(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        return {"ok": True, "exit_code": 0, "stdout": json.dumps({"verified": True, "admin": True, "version": "2.2.0"})}

    monkeypatch.setattr(guestexec, "guest_run_ps", run_guest)
    service = networkfault.build_service(cfg, environ={})
    transport = service.backends["windivert"].agent.transport
    transport.call("apply_filter", {"template_id": "safe", "fixture_id": "fixture-safe", "generation": 3})
    script = calls[-1]["script"]
    assert "-not $? -or" in script
    assert "$LASTEXITCODE -ne 0" in script


def test_guest_agent_behaviour_is_exercised_by_powershell_harness() -> None:
    """Guest fixture/hash/generation/expiry behaviour is pinned in recovery harness."""
    assert "test_expiry_restores_owned_fixture_after_manifest_deletion" in Path(
        __file__).with_name("test_network_fault_recovery_behaviour.py").read_text(encoding="utf-8")


def test_network_fault_status_filters_stored_vm_keys_by_resolved_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from hyperv_mcp import auditlog, vmident
    from hyperv_mcp import server as server_module
    from hyperv_mcp.networkfault import NetworkFaultProfile

    cfg = Config(allowed_vm_patterns=["test-vm-*"])
    cfg.unrestricted = False
    cfg.state_db_path = str(tmp_path / "status.db")
    cfg.leases.required = False
    profiles = [
        NetworkFaultProfile("visible", "fake", VM, "visible", OWNER, 1, 60, 1_700_000_060,
                            {}, {}, {"state": networkfault.STATE_APPLIED}, networkfault.STATE_APPLIED),
        NetworkFaultProfile("hidden", "fake", "aaaaaaaa-1234-5678-9abc-def012345678", "hidden",
                            OWNER, 1, 60, 1_700_000_060, {}, {},
                            {"state": networkfault.STATE_APPLIED}, networkfault.STATE_APPLIED),
    ]
    monkeypatch.setattr(networkfault, "build_service", lambda _cfg: type(
        "ProfileService", (), {"status": lambda _self, **_kwargs: profiles},
    )())
    monkeypatch.setattr(server_module, "_cfg", lambda: cfg)
    monkeypatch.setattr(auditlog, "current_agent_id", lambda: OWNER)
    resolved: list[str] = []

    def resolve(_cfg, *, vm_name: str = "", vm_id: str = "") -> vmident.VMRef:
        resolved.append(vm_id)
        names = {VM: "test-vm-visible", "aaaaaaaa-1234-5678-9abc-def012345678": "prod-hidden"}
        return vmident.VMRef(id=vm_id, name=names[vm_id])

    monkeypatch.setattr(vmident, "resolve", resolve)
    server_module._bootstrapped = False
    server_module.bootstrap({}, config=cfg)
    try:
        result = server_module.get_mcp()._tool_manager._tools[
            "hyperv_network_fault_status"].fn()
    finally:
        server_module._bootstrapped = False
        server_module._mcp = None
        server_module.CFG = None

    assert resolved == [VM, "aaaaaaaa-1234-5678-9abc-def012345678"]
    assert [item["path_key"] for item in result["profiles"]] == ["visible"]


def test_reconcile_does_not_upgrade_partial_or_unknown_to_applied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    backend = _Backend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})
    profile = service.apply(_request())

    backend.state = networkfault.STATE_PARTIAL
    partial = service.reconcile_profile(backend_id="fake", path_key=profile.path_key)
    assert partial is not None and partial.state == networkfault.STATE_PARTIAL
    row = store.profile_by_path("fake", profile.path_key)
    assert row is not None and row["quarantine"] == 1

    backend.state = networkfault.STATE_UNKNOWN
    unknown = service.reconcile_profile(backend_id="fake", path_key=profile.path_key)
    assert unknown is not None and unknown.state == networkfault.STATE_UNKNOWN
    assert unknown.effective["state"] == networkfault.STATE_UNKNOWN
    assert store.profile_by_path("fake", profile.path_key)["quarantine"] == 1


def test_template_removed_quarantine_preserves_interrupted_takeover_intent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    backend = _Backend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})
    first = service.apply(_request())
    store._connect().execute(
        "UPDATE network_fault_profiles SET generation=?, prior_generation=?, "
        "prior_effect_json=?, prior_desired_json=?, state='applying' WHERE profile_id=?",
        (first.generation + 1, first.generation, json.dumps(first.effective),
         json.dumps(first.desired), first.profile_id),
    )

    class RemovedTemplateBackend(_Backend):
        def readback(self, desired, *, request, path_key, generation, baseline=None):
            raise networkfault.NetworkFaultInvalid(
                "template removed", reason="not_allowlisted")

    service.backends["fake"] = RemovedTemplateBackend()
    recovered = service.reconcile_profile(backend_id="fake", path_key=first.path_key)

    assert recovered is not None and recovered.state == networkfault.STATE_UNKNOWN
    row = store.profile_by_path("fake", first.path_key)
    assert row is not None and row["quarantine"] == 1
    assert row["prior_generation"] == first.generation
    assert json.loads(row["prior_effect_json"]) == first.effective
    assert json.loads(row["prior_desired_json"]) == first.desired


def test_recovery_consumes_retained_prior_generation_before_finalizing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class RecoveryBackend(_Backend):
        def __init__(self) -> None:
            super().__init__()
            self.active_generation = 0
            self.cleared: set[int] = set()

        def apply(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
            self.active_generation = generation
            return {"state": networkfault.STATE_APPLIED, "generation": generation}

        def readback(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
            self.reads.append(generation)
            if generation in self.cleared:
                return {"state": networkfault.STATE_CLEARED, "generation": generation}
            if generation == self.active_generation:
                return {"state": networkfault.STATE_APPLIED, "generation": generation}
            return {"state": networkfault.STATE_UNKNOWN, "generation": generation}

        def clear(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
            self.clears.append(generation)
            self.cleared.add(generation)
            return {"state": networkfault.STATE_CLEARED, "generation": generation}

    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    backend = RecoveryBackend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})
    first = service.apply(_request())
    store._connect().execute(
        "UPDATE network_fault_profiles SET generation=?, prior_generation=?, prior_effect_json=?, prior_desired_json=?, state='applying' WHERE profile_id=?",
        (first.generation + 1, first.generation, json.dumps(first.effective),
         json.dumps(first.desired), first.profile_id),
    )
    recovered = service.reconcile_profile(backend_id="fake", path_key=first.path_key)
    assert recovered is not None and recovered.state == networkfault.STATE_UNKNOWN
    assert backend.reads == [first.generation, first.generation + 1, first.generation,
                             first.generation, first.generation + 1]
    assert backend.clears == [first.generation]
    retained = store.profile_by_path("fake", first.path_key)
    assert retained is not None and retained["quarantine"] == 1
    assert retained["prior_generation"] == first.generation


def test_reconcile_retains_current_effect_after_clearing_different_prior_effect(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    old_desired = {"type": "delay", "direction": "client_to_service"}
    current_desired = {"type": "loss", "direction": "service_to_client"}

    class RecoveryBackend(_Backend):
        def __init__(self) -> None:
            super().__init__()
            self.active_generation = 0
            self.active_desired: dict[str, Any] = {}

        def apply(self, desired: dict, *, request: networkfault.FaultRequest,
                  path_key: str, generation: int) -> dict:
            self.active_generation = generation
            self.active_desired = dict(desired)
            return {"state": networkfault.STATE_APPLIED, "generation": generation}

        def readback(self, desired: dict, *, request: networkfault.FaultRequest,
                     path_key: str, generation: int) -> dict:
            self.reads.append(generation)
            if generation == self.active_generation and desired == self.active_desired:
                return {"state": networkfault.STATE_APPLIED, "generation": generation,
                        "effect": dict(desired)}
            if generation == 1 and desired == old_desired:
                return {"state": networkfault.STATE_CLEARED, "generation": generation}
            return {"state": networkfault.STATE_UNKNOWN, "generation": generation}

    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    backend = RecoveryBackend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})
    first = service.apply(_request())
    backend.active_generation = first.generation + 1
    backend.active_desired = current_desired
    store._connect().execute(
        "UPDATE network_fault_profiles SET generation=?, desired_json=?, prior_generation=?, "
        "prior_effect_json=?, prior_desired_json=?, state='applying' WHERE profile_id=?",
        (first.generation + 1, json.dumps(current_desired), first.generation,
         json.dumps(first.effective), json.dumps(old_desired), first.profile_id),
    )

    recovered = service.reconcile_profile(backend_id="fake", path_key=first.path_key)

    assert recovered is not None and recovered.state == networkfault.STATE_APPLIED
    assert recovered.effective["effect"] == current_desired
    retained = store.profile_by_path("fake", first.path_key)
    assert retained is not None and retained["state"] == networkfault.STATE_APPLIED
    assert retained["quarantine"] == 0
    assert retained["prior_generation"] == 0


@pytest.mark.parametrize("purpose", ["clear", "expire"])
def test_clear_and_expire_remove_current_effect_after_different_prior_effect(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, purpose: str) -> None:
    old_desired = {"type": "delay", "direction": "client_to_service"}
    current_desired = {"type": "loss", "direction": "service_to_client"}

    class RecoveryBackend(_Backend):
        def __init__(self) -> None:
            super().__init__()
            self.effects: dict[int, dict[str, str]] = {}

        def apply(self, desired: dict, *, request: networkfault.FaultRequest,
                  path_key: str, generation: int) -> dict:
            self.effects[generation] = dict(desired)
            return {"state": networkfault.STATE_APPLIED, "generation": generation,
                    "effect": dict(desired)}

        def readback(self, desired: dict, *, request: networkfault.FaultRequest,
                     path_key: str, generation: int) -> dict:
            self.reads.append(generation)
            observed = next((effect for effect in self.effects.values() if effect == desired), None)
            if observed is not None:
                return {"state": networkfault.STATE_APPLIED, "generation": generation,
                        "effect": observed}
            return {"state": networkfault.STATE_CLEARED, "generation": generation}

        def clear(self, desired: dict, *, request: networkfault.FaultRequest,
                  path_key: str, generation: int) -> dict:
            self.clears.append(generation)
            effective = desired.get("effective", {})
            effect = effective.get("effect")
            for active_generation, active_effect in list(self.effects.items()):
                if active_effect == effect:
                    del self.effects[active_generation]
            return {"state": networkfault.STATE_CLEARED, "generation": generation}

    cfg = _cfg(tmp_path)
    clock = Clock()
    store = _store(monkeypatch, cfg, clock)
    backend = RecoveryBackend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})
    first = service.apply(_request())
    backend.effects[first.generation] = old_desired
    next_generation = first.generation + 1
    backend.effects[next_generation] = current_desired
    store._connect().execute(
        "UPDATE network_fault_profiles SET generation=?, desired_json=?, prior_generation=?, "
        "prior_effect_json=?, prior_desired_json=?, state='applying', expires_at=? WHERE profile_id=?",
        (next_generation, json.dumps(current_desired), first.generation,
         json.dumps({"state": networkfault.STATE_APPLIED, "effect": old_desired}),
         json.dumps(old_desired), 0 if purpose == "expire" else first.expires_at, first.profile_id),
    )

    if purpose == "clear":
        recovered = service.clear(
            backend_id=first.backend_id, path_key=first.path_key, owner=OWNER,
            generation=next_generation, confirm=True,
        )
    else:
        recovered_profiles = service.expire()
        assert len(recovered_profiles) == 1
        recovered = recovered_profiles[0]

    assert recovered.state == networkfault.STATE_CLEARED
    assert backend.effects == {}
    row = store.profile_by_path("fake", first.path_key)
    assert row is not None
    assert row["state"] == networkfault.STATE_CLEARED
    assert row["quarantine"] == 0
    assert row["prior_generation"] == 0


@pytest.mark.parametrize("purpose", ["clear", "expire"])
def test_clear_and_expire_remove_prior_when_current_generation_is_unknown(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, purpose: str) -> None:
    old_desired = {"type": "delay", "direction": "client_to_service"}
    current_desired = {"type": "loss", "direction": "service_to_client"}

    class WinDivertShapedBackend(_Backend):
        def __init__(self) -> None:
            super().__init__()
            self.effects: dict[int, dict[str, str]] = {}

        def apply(self, desired: dict, *, request: networkfault.FaultRequest,
                  path_key: str, generation: int) -> dict:
            self.effects[generation] = dict(desired)
            return {"state": networkfault.STATE_APPLIED, "generation": generation}

        def readback(self, desired: dict, *, request: networkfault.FaultRequest,
                     path_key: str, generation: int) -> dict:
            self.reads.append(generation)
            if not self.effects:
                return {"state": networkfault.STATE_CLEARED, "generation": generation}
            installed_generation, installed_desired = next(iter(self.effects.items()))
            if installed_generation != generation:
                return {"state": networkfault.STATE_UNKNOWN, "generation": installed_generation}
            if installed_desired == desired:
                return {"state": networkfault.STATE_APPLIED, "generation": installed_generation,
                        "effect": dict(installed_desired)}
            return {"state": networkfault.STATE_UNKNOWN, "generation": installed_generation}

        def clear(self, desired: dict, *, request: networkfault.FaultRequest,
                  path_key: str, generation: int) -> dict:
            self.clears.append(generation)
            if generation in self.effects:
                del self.effects[generation]
            return {"state": networkfault.STATE_CLEARED, "generation": generation}

    cfg = _cfg(tmp_path)
    clock = Clock()
    store = _store(monkeypatch, cfg, clock)
    backend = WinDivertShapedBackend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})
    first = service.apply(_request())
    next_generation = first.generation + 1
    backend.effects = {first.generation: old_desired}
    store._connect().execute(
        "UPDATE network_fault_profiles SET generation=?, desired_json=?, prior_generation=?, "
        "prior_effect_json=?, prior_desired_json=?, state='applying', expires_at=? WHERE profile_id=?",
        (next_generation, json.dumps(current_desired), first.generation,
         json.dumps({"state": networkfault.STATE_APPLIED, "generation": first.generation,
                     "effect": old_desired}),
         json.dumps(old_desired), 0 if purpose == "expire" else first.expires_at,
         first.profile_id),
    )

    if purpose == "clear":
        recovered = service.clear(
            backend_id=first.backend_id, path_key=first.path_key, owner=OWNER,
            generation=next_generation, confirm=True,
        )
    else:
        recovered_profiles = service.expire()
        assert len(recovered_profiles) == 1
        recovered = recovered_profiles[0]

    assert recovered.state == networkfault.STATE_CLEARED
    assert backend.effects == {}
    assert backend.clears == [first.generation]
    assert backend.reads[-4:] == [next_generation, first.generation,
                                  first.generation, next_generation]
    row = store.profile_by_path("fake", first.path_key)
    assert row is not None and row["state"] == networkfault.STATE_CLEARED
    assert row["quarantine"] == 0
    assert row["prior_generation"] == 0


def test_clear_resolves_prior_when_current_generation_is_already_cleared(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    old_desired = {"type": "delay", "direction": "client_to_service"}
    current_desired = {"type": "loss", "direction": "service_to_client"}

    class RecoveryBackend(_Backend):
        def __init__(self) -> None:
            super().__init__()
            self.effects: dict[int, dict[str, str]] = {}

        def apply(self, desired: dict, *, request: networkfault.FaultRequest,
                  path_key: str, generation: int) -> dict:
            self.effects[generation] = dict(desired)
            return {"state": networkfault.STATE_APPLIED, "generation": generation,
                    "effect": dict(desired)}

        def readback(self, desired: dict, *, request: networkfault.FaultRequest,
                     path_key: str, generation: int) -> dict:
            self.reads.append(generation)
            if any(effect == desired for effect in self.effects.values()):
                return {"state": networkfault.STATE_APPLIED, "generation": generation,
                        "effect": dict(desired)}
            return {"state": networkfault.STATE_CLEARED, "generation": generation}

        def clear(self, desired: dict, *, request: networkfault.FaultRequest,
                  path_key: str, generation: int) -> dict:
            effect = desired.get("effective", {}).get("effect")
            self.effects = {active_generation: active_effect
                            for active_generation, active_effect in self.effects.items()
                            if active_effect != effect}
            return {"state": networkfault.STATE_CLEARED, "generation": generation}

    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    backend = RecoveryBackend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})
    first = service.apply(_request())
    backend.effects = {first.generation: old_desired}
    next_generation = first.generation + 1
    store._connect().execute(
        "UPDATE network_fault_profiles SET generation=?, desired_json=?, prior_generation=?, "
        "prior_effect_json=?, prior_desired_json=?, state='applying' WHERE profile_id=?",
        (next_generation, json.dumps(current_desired), first.generation,
         json.dumps({"state": networkfault.STATE_APPLIED, "effect": old_desired}),
         json.dumps(old_desired), first.profile_id),
    )

    recovered = service.clear(
        backend_id=first.backend_id, path_key=first.path_key, owner=OWNER,
        generation=next_generation, confirm=True,
    )

    assert recovered.state == networkfault.STATE_CLEARED
    assert backend.effects == {}
    row = store.profile_by_path("fake", first.path_key)
    assert row is not None and row["state"] == networkfault.STATE_CLEARED
    assert row["quarantine"] == 0
    assert row["prior_generation"] == 0


def test_netem_apply_uses_requested_topology_after_validating_another_path() -> None:
    class Router:
        def __init__(self) -> None:
            self.paths: list[str] = []

        def write(self, *, path_id: str, direction: str, impairment: dict, generation: int) -> None:
            self.paths.append(path_id)

        def read(self, *, path_id: str, direction: str) -> dict:
            return {"active": True, "impairment": {"delay": 10}}

    topologies = {
        name: networkfault.RouterTopology(
            topology_id=name, management_nic="mgmt", data_interface="data",
            egress_queues={FORWARD: "q"})
        for name in ("router-a/ns-1", "router-a/ns-2")
    }
    router = Router()
    backend = networkfault.NetemBackend(router=router, topologies=topologies)
    first = networkfault.FaultRequest(
        backend_id="netem", vm_key=VM, owner=OWNER, desired={
            "topology_id": "router-a/ns-1", "impairments": {FORWARD: {"delay": 10}}})
    second = networkfault.FaultRequest(
        backend_id="netem", vm_key=VM, owner=OWNER, desired={
            "topology_id": "router-a/ns-2", "impairments": {FORWARD: {"delay": 20}}})
    a = backend.validate(first.desired, request=first)
    b = backend.validate(second.desired, request=second)
    backend.apply(a.desired, request=first, path_key=a.path_key, generation=1)
    assert router.paths[-1] == "router-a/ns-1"
    backend.apply(b.desired, request=second, path_key=b.path_key, generation=1)
    backend.apply(a.desired, request=first, path_key=a.path_key, generation=2)
    assert router.paths[-1] == "router-a/ns-1"


def test_native_readback_recognizes_unrestricted_and_durable_baseline() -> None:
    class Host:
        value: int | None = 0

        def read_bandwidth(self, vm_key: str, adapter_id: str) -> dict[str, Any]:
            return {"bits_per_s": self.value}

    host = Host()
    backend = networkfault.NativeBandwidthBackend(host=host)
    request = networkfault.FaultRequest(backend_id=backend.backend_id, vm_key=VM, owner=OWNER)
    desired = {"adapter_id": "nic-a", "bits_per_s": 100_000}
    assert backend.readback(desired, request=request, path_key="x", generation=1)["state"] == networkfault.STATE_CLEARED
    host.value = 75_000
    baseline = backend.readback(desired, request=request, path_key="x", generation=1)
    assert baseline["state"] == networkfault.STATE_UNKNOWN
    baseline = {"bits_per_s": 75_000}
    backend.readback(desired, request=request, path_key="x", generation=1, baseline=baseline)
    assert backend.readback(desired, request=request, path_key="x", generation=1, baseline=baseline)["state"] == networkfault.STATE_CLEARED


def test_expired_reservation_refusal_commits_quarantine(tmp_path: Path) -> None:
    db = str(tmp_path / "expired.db")
    store = statestore.open(db)
    first = store.profile_claim_path(
        "fake", f"fake:guest:{VM}", owner=OWNER, acknowledge=False,
        expected_generation=None, purpose="apply", vm_key=VM, ttl_s=30,
    )
    store._connect().execute(
        "UPDATE network_fault_profiles SET mutation_expires_at=1 WHERE profile_id=?",
        (first["profile_id"],),
    )
    store.close()
    clocked = statestore.Store(db, clock=Clock(10))
    with pytest.raises(statestore.StateStoreError, match="expired network-fault reservation quarantined"):
        clocked.profile_claim_path(
            "fake", f"fake:guest:{VM}", owner=OWNER, acknowledge=False,
            expected_generation=None, purpose="apply", vm_key=VM, ttl_s=30,
        )
    row = clocked.profile_by_path("fake", f"fake:guest:{VM}")
    assert row is not None and row["quarantine"] == 1 and row["state"] == "unknown"
    clocked.close()


def test_apply_persists_expired_reservation_quarantine_without_live_lease(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    clock = Clock()
    store = _store(monkeypatch, cfg, clock)
    claim = store.profile_claim_path(
        "fake", f"fake:guest:{VM}", owner=OWNER, acknowledge=False,
        expected_generation=None, purpose="apply", vm_key=VM, ttl_s=30,
    )
    store.profile_finalize(
        claim["profile_id"], claim["claim_id"], claim["generation"], "applied",
        desired={"template_id": "safe"}, baseline={},
        effective={"state": "applied"}, expires_at=clock.now + 30, quarantine=False,
    )
    with store.transaction():
        store._connect().execute(
            "UPDATE network_fault_profiles SET mutation_expires_at=1 WHERE profile_id=?",
            (claim["profile_id"],),
        )
    service = networkfault.NetworkFaultService(cfg, backends={"fake": _Backend()})

    with pytest.raises(networkfault.NetworkFaultConflict) as refused:
        service.apply(_request())

    assert refused.value.reason == "conflict"
    row = store.profile_by_path("fake", f"fake:guest:{VM}")
    assert row is not None
    assert row["quarantine"] == 1 and row["state"] == "unknown"
    assert row["effective_json"] == '{"state":"unknown"}'
    assert store.lease_rows_live(f"fake:guest:{VM}", clock.now, None) == []


def test_v6_upgrade_records_a_restorable_pre_migration_backup(tmp_path: Path) -> None:
    db = str(tmp_path / "legacy.db")
    created = statestore.open(db)
    created.close()
    con = sqlite3.connect(db)
    try:
        con.execute("DROP TABLE network_fault_profiles")
        con.execute("DELETE FROM meta WHERE key='network_fault_v7_backup'")
        con.execute("PRAGMA user_version=6")
        con.commit()
    finally:
        con.close()
    migrated = statestore.open(db)
    try:
        con = sqlite3.connect(db)
        try:
            recorded = con.execute(
                "SELECT value FROM meta WHERE key='network_fault_v7_backup'"
            ).fetchone()
        finally:
            con.close()
        assert recorded is not None
        backup = Path(recorded[0])
        assert backup.exists()
        old = sqlite3.connect(backup)
        try:
            assert old.execute("PRAGMA user_version").fetchone()[0] == 6
            assert old.execute(
                "SELECT 1 FROM sqlite_master WHERE name='network_fault_profiles'"
            ).fetchone() is None
        finally:
            old.close()
        assert "network_fault_v7_backup" in statestore.restore_pre_v7_backup.__doc__  # documented recovery CLI
    finally:
        migrated.close()


def test_unverified_takeover_clear_retains_prior_generation_and_effect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    backend = _Backend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})
    first = service.apply(_request())
    backend.fail_clear = True
    with pytest.raises(networkfault.NetworkFaultUnknown):
        service.apply(_request())
    row = store.profile_by_path("fake", first.path_key)
    assert row is not None and row["quarantine"] == 1
    assert row["prior_generation"] == first.generation
    assert json.loads(row["prior_effect_json"]) == first.effective


def test_native_baseline_match_precedes_desired_cap_match() -> None:
    class Host:
        def read_bandwidth(self, vm_key: str, adapter_id: str) -> dict[str, Any]:
            return {"bits_per_s": 50_000}

    backend = networkfault.NativeBandwidthBackend(host=Host())
    request = networkfault.FaultRequest(backend_id=backend.backend_id, vm_key=VM, owner=OWNER)
    observed = backend.readback(
        {"adapter_id": "nic-a", "bits_per_s": 50_000}, request=request,
        path_key="native:vm:key:nic-a", generation=1, baseline={"bits_per_s": 50_000},
    )
    assert observed["state"] == networkfault.STATE_CLEARED


def test_pruning_cleared_windivert_profile_preserves_generation_floor(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    path_key = f"windivert:guest:{VM}"
    for generation in range(1, 4):
        claim = store.profile_claim_path(
            "windivert", path_key, owner=OWNER, acknowledge=True,
            expected_generation=None, purpose="apply", vm_key=VM, ttl_s=60,
        )
        assert claim["generation"] == generation
        store.profile_finalize(
            claim["profile_id"], claim["claim_id"], generation,
            networkfault.STATE_CLEARED, desired={"template_id": "safe"},
            baseline={}, effective={"state": networkfault.STATE_CLEARED},
            expires_at=store.now() + 60, quarantine=False,
        )

    assert store.profile_prune_cleared(keep_latest=0) == 1

    next_claim = store.profile_claim_path(
        "windivert", path_key, owner=OWNER, acknowledge=True,
        expected_generation=None, purpose="apply", vm_key=VM, ttl_s=60,
    )

    assert next_claim["generation"] == 4


def test_expired_native_profile_stays_cleared_after_expiry_sweep(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    clock = Clock()
    store = _store(monkeypatch, cfg, clock)
    host = _NativeHost(
        {VM: [{"adapter_id": "nic-a", "name": "nic-a"}]},
        bandwidth={(VM, "nic-a"): 5_000_000},
    )
    service, _backend = _native_service(cfg, host)

    applied = service.apply(_native_request(bits_per_s=1_000_000))
    cleared = service.clear(
        backend_id=applied.backend_id, path_key=applied.path_key, owner=OWNER,
        generation=applied.generation, confirm=True,
    )
    assert cleared.state == networkfault.STATE_CLEARED
    assert cleared.baseline["bits_per_s"] == 5_000_000
    assert host.bandwidth[(VM, "nic-a")] == 5_000_000

    clock.now = cleared.expires_at + 1
    service.expire()

    row = store.profile_by_path(applied.backend_id, applied.path_key)
    assert row is not None
    baseline = json.loads(row["baseline_json"])
    assert (row["state"], row["quarantine"], baseline["bits_per_s"]) == (
        networkfault.STATE_CLEARED, 0, 5_000_000,
    )
    assert row["generation"] == applied.generation
    assert baseline == {"adapter_id": "nic-a", "bits_per_s": 5_000_000}
    assert host.bandwidth[(VM, "nic-a")] == 5_000_000


def test_expiry_sqlite_failure_skips_only_the_failing_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    cfg = _cfg(tmp_path)
    first = networkfault.NetworkFaultProfile(
        "first", "fake", VM, "fake:guest:first", OWNER, 1, 60, 0,
        {}, {}, {"state": networkfault.STATE_APPLIED}, networkfault.STATE_APPLIED,
    )
    second = networkfault.NetworkFaultProfile(
        "second", "fake", VM, "fake:guest:second", OWNER, 1, 60, 0,
        {}, {}, {"state": networkfault.STATE_APPLIED}, networkfault.STATE_APPLIED,
    )

    class ProfileStore:
        def now(self) -> float:
            return 1.0

        def profile_by_path(self, backend_id: str, path_key: str) -> dict[str, Any] | None:
            profiles = {profile.path_key: profile for profile in (first, second)}
            profile = profiles.get(path_key)
            if profile is None:
                return None
            return {
                "owner": profile.owner, "generation": profile.generation,
                "state": profile.state, "quarantine": 0,
            }

    service = networkfault.NetworkFaultService(cfg, backends={})
    monkeypatch.setattr(service, "_store", lambda: ProfileStore())
    attempts: list[str] = []

    def mutate(backend_id: str, path_key: str, **_kwargs: Any) -> networkfault.NetworkFaultProfile:
        attempts.append(path_key)
        if path_key == first.path_key:
            raise sqlite3.OperationalError("database is locked")
        return second

    monkeypatch.setattr(service, "_mutate_recovery", mutate)
    caplog.set_level("WARNING", logger=networkfault.__name__)

    assert service.expire(snapshot=[first, second]) == [second]
    assert attempts == [first.path_key, second.path_key]
    assert any("expiry recovery failed" in record.getMessage() and "OperationalError" in record.getMessage()
               for record in caplog.records)


def test_windivert_manifest_requires_boolean_approval_flag(tmp_path: Path) -> None:
    cfg = _cfg(tmp_path)
    cfg.network_fault.windivert_templates = {
        "unsafe": {
            "guest_id": VM, "fixture_id": "fixture-unsafe",
            "bounded": True, "approved": "false",
        },
    }

    with pytest.raises(networkfault.NetworkFaultInvalid) as refused:
        networkfault.build_service(cfg, environ={})
    assert refused.value.reason == "invalid_bounds"

    cfg.network_fault.windivert_templates = {
        "safe": {"guest_id": VM, "fixture_id": "fixture-safe", "bounded": True},
    }
    service = networkfault.build_service(cfg, environ={})
    assert service.backends["windivert"].templates["safe"].approved is False


def test_windivert_attestation_targets_selected_guest_and_precedes_apply(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hyperv_mcp import credentials, guestexec

    cfg = _cfg(tmp_path)
    cfg.network_fault.windivert_templates = {
        "first": {"guest_id": "guest-a", "fixture_id": "fixture-a", "approved": True, "bounded": True},
        "second": {"guest_id": "guest-b", "fixture_id": "fixture-b", "approved": True, "bounded": True},
    }
    monkeypatch.setattr(credentials, "resolve_guest", lambda **_kwargs: object())
    guest_calls: list[tuple[str, str]] = []
    attestation_count = 0

    def run_guest(*_args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal attestation_count
        script = kwargs["script"]
        guest_calls.append((script, kwargs["vm_id"]))
        attested_guest = "guest-b"
        if "-Method 'attestation'" not in script:
            attested_guest = "guest-a"
        else:
            attestation_count += 1
            if attestation_count > 1:
                attested_guest = "guest-a"
        payload = {
            "verified": True, "admin": True, "version": "2.2.0",
            "guest_id": attested_guest,
        }
        return {"ok": True, "exit_code": 0, "stdout": json.dumps(payload)}

    monkeypatch.setattr(guestexec, "guest_run_ps", run_guest)
    service = networkfault.build_service(cfg, environ={})
    request = networkfault.FaultRequest(
        backend_id="windivert", vm_key=VM, owner=OWNER, confirm=True,
        desired={"template_id": "second"},
    )
    validated = service.backends["windivert"].validate(request.desired, request=request)
    assert validated.path_key.endswith("guest-b")
    with pytest.raises(networkfault.NetworkFaultDenied):
        service.backends["windivert"].apply(
            request.desired, request=request, path_key=validated.path_key, generation=1,
        )
    assert [call[1] for call in guest_calls] == ["guest-b", "guest-b"]
    assert "-Method 'attestation'" in guest_calls[0][0]
    assert "-Method 'attestation'" in guest_calls[1][0]


def test_pre_v7_backup_is_locked_validated_and_not_replaced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = str(tmp_path / "concurrent.db")
    created = statestore.open(db)
    created.close()
    con = sqlite3.connect(db)
    try:
        con.execute("DROP TABLE network_fault_profiles")
        con.execute("DELETE FROM meta WHERE key='network_fault_v7_backup'")
        con.execute("PRAGMA user_version=6")
        con.commit()
    finally:
        con.close()
    original = statestore._backup_pre_v7
    calls: list[int] = []

    def locked_backup(con: sqlite3.Connection, path: str) -> str:
        if con.in_transaction:
            calls.append(int(con.execute("PRAGMA user_version").fetchone()[0]))
        return original(con, path)

    monkeypatch.setattr(statestore, "_backup_pre_v7", locked_backup)
    migrated = statestore.open(db)
    try:
        assert calls == [6]
        con = sqlite3.connect(db)
        try:
            backup_path = con.execute(
                "SELECT value FROM meta WHERE key='network_fault_v7_backup'"
            ).fetchone()[0]
        finally:
            con.close()
        backup = sqlite3.connect(backup_path)
        try:
            assert 0 < backup.execute("PRAGMA user_version").fetchone()[0] < 7
            assert backup.execute(
                "SELECT 1 FROM sqlite_master WHERE name='network_fault_profiles'"
            ).fetchone() is None
        finally:
            backup.close()
        con = sqlite3.connect(db)
        try:
            assert con.execute(
                "SELECT value FROM meta WHERE key='network_fault_v7_backup'"
            ).fetchone()[0] == backup_path
        finally:
            con.close()
    finally:
        migrated.close()


def test_an_established_pre_v7_backup_is_never_replaced(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The recorded pre-v7 snapshot path is reused rather than replaced."""
    db = str(tmp_path / "established.db")
    # Build a v6-shaped store the way the migration expects to find one: a
    # current store rolled back to the pre-v7 shape (the other tables stay).
    seeded = statestore.open(db)
    seeded.close()
    con = sqlite3.connect(db)
    try:
        con.execute("DROP TABLE network_fault_profiles")
        con.execute("PRAGMA user_version=6")
        con.commit()
    finally:
        con.close()
    # the first migration records the pre-v7 backup
    first = statestore.open(db)
    try:
        con = sqlite3.connect(db)
        try:
            recorded = con.execute(
                "SELECT value FROM meta WHERE key='network_fault_v7_backup'"
            ).fetchone()
            assert recorded is not None, "the first migration must record a backup"
            original_backup = str(recorded[0])
            # roll the store back to the pre-v7 shape, KEEPING the recorded backup
            con.execute("DROP TABLE network_fault_profiles")
            con.execute("PRAGMA user_version=6")
            con.commit()
        finally:
            con.close()
        validations: list[str] = []
        original_validate = statestore._validate_pre_v7_snapshot

        def counting(path: str) -> None:
            validations.append(path)
            original_validate(path)

        monkeypatch.setattr(statestore, "_validate_pre_v7_snapshot", counting)
        second = statestore.open(db)
        try:
            assert original_backup in validations, "the migration must query the recorded snapshot path under the write lock"
        finally:
            second.close()
        con = sqlite3.connect(db)
        try:
            again = con.execute(
                "SELECT value FROM meta WHERE key='network_fault_v7_backup'"
            ).fetchone()[0]
        finally:
            con.close()
        assert str(again) == original_backup, "the recorded backup path must not be replaced"
        backup = sqlite3.connect(str(again))
        try:
            assert 0 < backup.execute("PRAGMA user_version").fetchone()[0] < 7, (
                "the recorded backup must be a pre-v7 snapshot")
        finally:
            backup.close()
    finally:
        first.close()


def test_shared_native_vm_serializes_different_adapters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    lease_keys: list[str] = []
    acquire = networkfault.leases.acquire

    def record_lease_key(cfg, vm_key, scopes, agent, **kwargs):
        if "network_fault" in scopes:
            lease_keys.append(vm_key)
        return acquire(cfg, vm_key, scopes, agent, **kwargs)

    monkeypatch.setattr(networkfault.leases, "acquire", record_lease_key)
    host = _NativeHost({
        VM: [
            {"adapter_id": "nic-a", "name": "nic-a"},
            {"adapter_id": "nic-b", "name": "nic-b"},
        ],
    })
    service, _backend = _native_service(cfg, host, shared_vms=(VM,))

    owner_profile = service.apply(_native_request(adapter_id="nic-a"))
    assert owner_profile.path_key == f"native_hyperv_bandwidth:vm:{VM}:nic-a"
    assert lease_keys == [f"native_hyperv_bandwidth:vm:{VM}"]
    writes_before = len(host.mutations)
    for acknowledge in (False, True):
        with pytest.raises(networkfault.NetworkFaultConflict) as refused:
            service.apply(_native_request(
                adapter_id="nic-b", owner="peer-owner", acknowledge=acknowledge))
        assert refused.value.reason == "conflict"
        assert len(host.mutations) == writes_before
        assert store.profile_by_path(
            "native_hyperv_bandwidth", f"native_hyperv_bandwidth:vm:{VM}:nic-b") is None

    profiles = service.status(backend_id="native_hyperv_bandwidth", vm_key=VM)
    assert len(profiles) == 1 and profiles[0].owner == OWNER
    assert profiles[0].path_key == owner_profile.path_key
    assert lease_keys == [f"native_hyperv_bandwidth:vm:{VM}"] * 3


def test_unacknowledged_peer_mutation_is_refused_before_the_durable_claim(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A refused peer mutation is an ADMISSION decision: nothing durable moves.

    The shared-path conflict is decided BEFORE the durable claim, so a refused
    peer's apply must leave the owner's profile row byte-for-byte as it was - not
    only its owner, but its generation, its state, its intent and its recorded
    effect - and must not have entered the claim at all.  A refusal that advanced
    the generation or replaced the intent would still refuse, still write no
    adapter and still leave the owner unchanged, and the profile would be
    corrupt.

    The claim is spied on because the refusal exists at two levels: an early
    service-level check and the store's own in-transaction backstop.  They are
    the same condition, so the refusal ALONE cannot tell them apart - but the
    early one is observable, because the store's claim is never entered.
    """
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    host = _NativeHost({VM: [{"adapter_id": "nic-a", "name": "nic-a"}]})
    service, _backend = _native_service(cfg, host, shared_vms=(VM,))

    owner_profile = service.apply(_native_request(adapter_id="nic-a"))
    path_key = owner_profile.path_key
    before = store.profile_by_path("native_hyperv_bandwidth", path_key)
    assert before is not None, "the owner's profile must be durable"
    snapshot = dict(before)
    writes_before = len(host.mutations)

    claims: list[tuple] = []
    real_claim = statestore.Store.profile_claim_path

    def spy_claim(self, *args, **kwargs):
        claims.append((args, kwargs))
        return real_claim(self, *args, **kwargs)

    monkeypatch.setattr(statestore.Store, "profile_claim_path", spy_claim)

    with pytest.raises(networkfault.NetworkFaultConflict) as refused:
        service.apply(_native_request(adapter_id="nic-a", owner="peer-owner"))
    assert refused.value.reason == "conflict"

    assert not claims, (
        f"the shared-path conflict must be decided before the durable claim, "
        f"but the claim was entered {len(claims)} time(s)")
    assert len(host.mutations) == writes_before, (
        f"a refused peer mutation must write no adapter, got "
        f"{host.mutations[writes_before:]}")
    after = store.profile_by_path("native_hyperv_bandwidth", path_key)
    assert after is not None, "the owner's profile must still be there"
    changed = [(key, snapshot.get(key), after.get(key))
               for key in sorted(set(snapshot) | set(after))
               if snapshot.get(key) != after.get(key)]
    assert not changed, (
        f"a refused peer mutation must change no durable column, changed {changed}")
    assert after["generation"] == snapshot["generation"]
    assert after["state"] == snapshot["state"]
    assert after["owner"] == snapshot["owner"]
    assert after["desired_json"] == snapshot["desired_json"]
    assert after["effective_json"] == snapshot["effective_json"]


def test_native_baseline_read_failure_finalizes_unknown_without_writing(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class UnreadableBaselineHost(_NativeHost):
        def read_bandwidth(self, vm_key, adapter_id):
            raise RuntimeError("host unavailable during baseline capture")

    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    host = UnreadableBaselineHost({VM: [{"adapter_id": "nic-a", "name": "nic-a"}]})
    service, _backend = _native_service(cfg, host)

    profile = service.apply(_native_request())

    assert profile.state == networkfault.STATE_UNKNOWN
    assert profile.effective == {"state": networkfault.STATE_UNKNOWN}
    assert host.mutations == []
    durable = store.profile_by_path(profile.backend_id, profile.path_key)
    assert durable is not None and durable["state"] == networkfault.STATE_UNKNOWN
    assert durable["quarantine"] == 1


def test_native_takeover_verifies_restored_nonzero_prior_baseline(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    _store(monkeypatch, cfg)
    host = _NativeHost(
        {VM: [{"adapter_id": "nic-a", "name": "nic-a"}]},
        bandwidth={(VM, "nic-a"): 50_000},
    )
    service, _backend = _native_service(cfg, host)

    service.apply(_native_request(bits_per_s=100_000))
    takeover = service.apply(_native_request(
        owner="peer-owner", acknowledge=True, bits_per_s=200_000))

    assert takeover.state == networkfault.STATE_APPLIED
    assert takeover.baseline["bits_per_s"] == 50_000
    assert host.bandwidth[(VM, "nic-a")] == 200_000
    assert host.mutations == [
        (VM, "nic-a", 100_000),
        (VM, "nic-a", 50_000),
        (VM, "nic-a", 200_000),
    ]


def test_shared_native_adapter_takeover_restores_each_adapters_baseline(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cfg(tmp_path)
    _store(monkeypatch, cfg)
    host = _NativeHost(
        {VM: [
            {"adapter_id": "nic-a", "name": "nic-a"},
            {"adapter_id": "nic-b", "name": "nic-b"},
        ]},
        bandwidth={(VM, "nic-a"): 50_000, (VM, "nic-b"): 75_000},
    )
    service, backend = _native_service(cfg, host, shared_vms=(VM,))

    first = service.apply(_native_request(adapter_id="nic-a", bits_per_s=100_000))
    writes_before = list(host.mutations)
    with pytest.raises(networkfault.NetworkFaultConflict) as refused:
        service.apply(_native_request(
            adapter_id="nic-b", owner="peer-owner", acknowledge=True,
            bits_per_s=200_000))

    assert first.state == networkfault.STATE_APPLIED
    assert refused.value.reason == "conflict"
    assert host.mutations == writes_before
    assert host.bandwidth[(VM, "nic-a")] == 100_000
    assert host.bandwidth[(VM, "nic-b")] == 75_000

    with pytest.raises(networkfault.NetworkFaultUnknown):
        backend.clear(
            {"effective": {"adapter_id": "nic-b"},
             "baseline": {"adapter_id": "nic-a", "bits_per_s": 50_000}},
            request=_native_request(adapter_id="nic-b"),
            path_key=first.path_key, generation=first.generation,
        )
    assert host.mutations == writes_before
    assert host.bandwidth[(VM, "nic-a")] == 100_000
    assert host.bandwidth[(VM, "nic-b")] == 75_000


@pytest.mark.parametrize("recovery", ["reconcile", "clear"])
def test_native_interrupted_takeover_recovery_verifies_nonzero_baseline(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recovery: str) -> None:
    class SimulatedCrash(BaseException):
        pass

    class RecordingBackend(networkfault.NativeBandwidthBackend):
        def __init__(self, host: Any) -> None:
            super().__init__(host=host, shared_vms=(VM,))
            self.readbacks: list[tuple[int, dict[str, Any] | None, dict[str, Any]]] = []

        def apply(
                self, desired: dict, *, request: networkfault.FaultRequest,
                path_key: str, generation: int) -> dict:
            effective = super().apply(
                desired, request=request, path_key=path_key, generation=generation)
            if request.owner == "peer-owner":
                raise SimulatedCrash
            return effective

        def readback(
                self, desired: dict, *, request: networkfault.FaultRequest,
                path_key: str, generation: int,
                baseline: dict[str, Any] | None = None) -> dict:
            result = super().readback(
                desired, request=request, path_key=path_key,
                generation=generation, baseline=baseline)
            self.readbacks.append((generation, baseline, result))
            return result

    cfg = _cfg(tmp_path)
    clock = Clock()
    store = _store(monkeypatch, cfg, clock)
    host = _NativeHost(
        {VM: [{"adapter_id": "nic-a", "name": "nic-a"}]},
        bandwidth={(VM, "nic-a"): 50_000},
    )
    backend = RecordingBackend(host)
    service = networkfault.NetworkFaultService(
        cfg, backends={backend.backend_id: backend})
    first = service.apply(_native_request(bits_per_s=100_000))
    with pytest.raises(SimulatedCrash):
        service.apply(_native_request(
            owner="peer-owner", acknowledge=True, bits_per_s=200_000))
    takeover = store.profile_by_path(first.backend_id, first.path_key)
    assert takeover is not None
    assert takeover["generation"] == first.generation + 1
    assert host.bandwidth[(VM, "nic-a")] == 200_000

    # The apply left an applying row after g2's host write but before
    # profile_finalize, retaining g1 as prior.
    durable = store.profile_by_path(first.backend_id, first.path_key)
    assert durable is not None
    assert durable["generation"] == first.generation + 1
    assert durable["prior_generation"] == first.generation
    assert json.loads(durable["prior_effect_json"]) == first.effective
    assert json.loads(durable["prior_desired_json"]) == first.desired
    assert json.loads(durable["desired_json"]) == {
        "adapter_id": "nic-a", "bits_per_s": 200_000}
    assert json.loads(durable["baseline_json"]) == {
        "bits_per_s": 50_000, "adapter_id": "nic-a"}
    assert json.loads(durable["effective_json"]) == {}
    assert durable["state"] == "applying"
    clock.now += 301  # Let the abandoned crashed-process reservation expire.

    if recovery == "reconcile":
        recovered = service.reconcile_profile(
            backend_id=first.backend_id, path_key=first.path_key)
    else:
        recovered = service.clear(
            backend_id=first.backend_id, path_key=first.path_key, owner="peer-owner",
            generation=takeover["generation"], confirm=True)

    assert recovered is not None
    assert recovered.state == networkfault.STATE_CLEARED
    assert host.bandwidth[(VM, "nic-a")] == 50_000
    assert host.mutations[-1] == (VM, "nic-a", 50_000)
    prior_restoration_checks = [
        (baseline, result)
        for generation, baseline, result in backend.readbacks
        if generation == first.generation and result.get("bits_per_s") == 50_000
    ]
    assert prior_restoration_checks, "recovery must read back the restored prior adapter"
    assert prior_restoration_checks[-1][0] == {
        "bits_per_s": 50_000, "adapter_id": "nic-a"}
    assert prior_restoration_checks[-1][1]["state"] == networkfault.STATE_CLEARED
    finalized = store.profile_by_path(first.backend_id, first.path_key)
    assert finalized is not None and finalized["state"] == "cleared"
    assert finalized["quarantine"] == 0
    assert finalized["mutation_expires_at"] == 0
    assert finalized["claim_id"] == ""
    assert finalized["prior_generation"] == 0
    assert json.loads(finalized["prior_effect_json"]) == {}
    assert json.loads(finalized["prior_desired_json"]) == {}


def _shared_vm_service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A shared native VM with two adapters, and the store it runs on."""
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    host = _NativeHost({
        VM: [
            {"adapter_id": "nic-a", "name": "nic-a"},
            {"adapter_id": "nic-b", "name": "nic-b"},
        ],
    })
    service, _backend = _native_service(cfg, host, shared_vms=(VM,))
    return cfg, store, host, service


def _seed_profile(store: statestore.Store, adapter_id: str, state: str) -> dict:
    """A durable profile row for one adapter, left in the given state."""
    path_key = f"native_hyperv_bandwidth:vm:{VM}:{adapter_id}"
    claim = store.profile_claim_path(
        "native_hyperv_bandwidth", path_key, owner=OWNER, acknowledge=False,
        expected_generation=None, purpose="apply", vm_key=VM, ttl_s=60)
    if state != "applying":
        store.profile_finalize(
            claim["profile_id"], claim["claim_id"], int(claim["generation"]), state,
            desired={"adapter_id": adapter_id, "bits_per_s": 100_000},
            baseline={"adapter_id": adapter_id, "bits_per_s": None},
            effective={"state": state, "adapter_id": adapter_id},
            expires_at=store.now() + 60, quarantine=state == "unknown")
    return claim


def test_shared_vm_refuses_another_adapter_for_the_same_owner(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The same owner cannot claim a second adapter of a shared VM either."""
    _cfg_, store, host, service = _shared_vm_service(tmp_path, monkeypatch)
    service.apply(_native_request(adapter_id="nic-a"))
    writes_before = len(host.mutations)
    with pytest.raises(networkfault.NetworkFaultConflict) as refused:
        service.apply(_native_request(adapter_id="nic-b"))
    assert refused.value.reason == "conflict"
    assert len(host.mutations) == writes_before
    assert store.profile_by_path(
        "native_hyperv_bandwidth", f"native_hyperv_bandwidth:vm:{VM}:nic-b") is None


@pytest.mark.parametrize("state", ["applying", "applied", "partial", "unknown"])
def test_shared_vm_refuses_another_adapter_while_a_fault_is_unsettled(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str) -> None:
    """Every unsettled state blocks another adapter; only a settled one does not."""
    _cfg_, store, host, service = _shared_vm_service(tmp_path, monkeypatch)
    _seed_profile(store, "nic-a", state)
    writes_before = len(host.mutations)
    with pytest.raises(networkfault.NetworkFaultConflict) as refused:
        service.apply(_native_request(adapter_id="nic-b"))
    assert refused.value.reason == "conflict"
    assert len(host.mutations) == writes_before
    assert store.profile_by_path(
        "native_hyperv_bandwidth", f"native_hyperv_bandwidth:vm:{VM}:nic-b") is None


def test_shared_vm_cleared_adapter_does_not_block_a_later_adapter(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A cleared adapter is restored, so it must not keep the shared VM unusable."""
    _cfg_, store, host, service = _shared_vm_service(tmp_path, monkeypatch)
    applied = service.apply(_native_request(adapter_id="nic-a"))
    cleared = service.clear(
        backend_id=networkfault.NativeBandwidthBackend.backend_id,
        path_key=applied.path_key, owner=OWNER, generation=applied.generation, confirm=True)
    assert cleared.state == networkfault.STATE_CLEARED

    writes_before = len(host.mutations)
    profile = service.apply(_native_request(adapter_id="nic-b"))
    assert profile.state == networkfault.STATE_APPLIED
    assert profile.desired["adapter_id"] == "nic-b"
    assert len(host.mutations) == writes_before + 1


def test_shared_vm_recovery_is_not_blocked_by_the_exclusivity(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The exclusivity guards an APPLY; a recovery of another adapter still runs."""
    _cfg_, store, host, service = _shared_vm_service(tmp_path, monkeypatch)
    claim_a = _seed_profile(store, "nic-a", "applied")
    _seed_profile(store, "nic-b", "unknown")
    path_a = f"native_hyperv_bandwidth:vm:{VM}:nic-a"
    row = store.profile_by_path("native_hyperv_bandwidth", path_a)
    assert row is not None and row["owner"] == OWNER
    cleared = service.clear(
        backend_id=networkfault.NativeBandwidthBackend.backend_id,
        path_key=path_a, owner=OWNER, generation=int(claim_a["generation"]), confirm=True)
    assert cleared.state == networkfault.STATE_CLEARED


def test_shared_vm_serializes_concurrent_same_owner_applies(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Two concurrent applies from the SAME owner must not both reach the host.

    The first operation is paused after it has READ the exclusivity check and
    before it claims, so the second one would read an empty VM if the check and
    the claim were not one transaction.  The pause ends when the second
    operation has claimed - which is what an unserialized implementation does -
    or after a short timeout, which is what happens when the claim is correctly
    serialized behind the first operation's transaction.
    """
    _cfg_, store, host, service = _shared_vm_service(tmp_path, monkeypatch)
    original_list = store.profile_list
    # The store-side predicate is what the fixed implementation reads; an
    # implementation that decides the exclusivity in the service reads the
    # profile list instead.  The pin pauses after whichever read it observes,
    # so it bites both shapes.
    original_conflict = getattr(store, "profile_vm_conflict", None)
    original_claim = store.profile_claim_path
    paused = threading.Event()
    claimed = threading.Event()
    resume = threading.Event()

    def pause_after_read() -> None:
        if not paused.is_set():
            paused.set()
            resume.wait(10)

    def pausing_list(*args, **kwargs):
        rows = original_list(*args, **kwargs)
        pause_after_read()
        return rows

    def pausing_conflict(*args, **kwargs):
        conflict = original_conflict(*args, **kwargs)
        pause_after_read()
        return conflict

    def signalling_claim(*args, **kwargs):
        result = original_claim(*args, **kwargs)
        claimed.set()
        return result

    monkeypatch.setattr(store, "profile_list", pausing_list)
    if original_conflict is not None:
        monkeypatch.setattr(store, "profile_vm_conflict", pausing_conflict)
    monkeypatch.setattr(store, "profile_claim_path", signalling_claim)

    results: dict[str, str] = {}

    def run(name: str, adapter_id: str) -> None:
        try:
            service.apply(_native_request(adapter_id=adapter_id))
        except networkfault.NetworkFaultError:
            results[name] = "refused"
        else:
            results[name] = "applied"

    first = threading.Thread(target=run, args=("first", "nic-a"))
    first.start()
    assert paused.wait(10), "the first apply never reached the exclusivity check"
    second = threading.Thread(target=run, args=("second", "nic-b"))
    second.start()
    claimed.wait(2)
    resume.set()
    first.join(30)
    second.join(30)

    assert not first.is_alive() and not second.is_alive()
    assert sorted(results.values()) == ["applied", "refused"], results
    assert len(host.mutations) == 1, host.mutations
    profiles = service.status(backend_id="native_hyperv_bandwidth", vm_key=VM)
    assert len(profiles) == 1, profiles


def test_a_live_network_fault_path_lease_refuses_a_foreign_lifecycle_acquire(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The lease layer's REVERSE exclusion is behavioural, not merely present.

    `leases.acquire` carries two arms. A `network_fault` acquire is refused while a
    `lifecycle` lease is live on the owning VM (lines 341-350) — that direction is
    pinned by the frozen C18. A `lifecycle` acquire is refused while a `network_fault`
    row is live on that VM (lines 351-357) — and until now NOTHING asserted it: the
    Phase 4.5 review's mutant M29-R50 deleted the whole arm and the selected suite
    stayed green (55 passed, 0 failed, 0 errors), which is dead code wearing the costume
    of an invariant.

    This is a behavioural pin, not a source-text one: it drives the real acquire path
    and observes the refusal. Deleting the arm fails here.

    The requester must be a DIFFERENT agent from the fault holder. The repo's lease
    model never lets an identity block itself (``leases.conflicts`` arm 3 and the owner
    filter in ``statestore.lease_candidates_by_scope``), so a same-owner pin would pass
    for the wrong reason and the mutant would survive it too.
    """
    cfg = _cfg(tmp_path)
    _store(monkeypatch, cfg)
    # A VM-scoped path key: `leases._path_vm` recovers the owning VM from the ":vm:"
    # marker, and that mapping is what lets a path-keyed fault row block a VM-keyed
    # lifecycle acquire. Without the marker the reverse arm cannot see the row at all.
    path_key = f"native_hyperv_bandwidth:vm:{VM}:nic-a"
    requester = "review-lifecycle-requester"

    granted = leases.acquire(cfg, path_key, ["network_fault"], OWNER)
    assert granted, "the fault-side lease must be granted before its blocking power is tested"

    # Negative control: a foreign lifecycle acquire on the OWNING VM is refused, and the
    # refusal names the fault holder and the fault scope rather than being anonymous.
    with pytest.raises(leases.LeaseConflict) as refused:
        leases.acquire(cfg, VM, ["lifecycle"], requester)
    assert refused.value.holder_agent == OWNER, refused.value.holder_agent
    assert "network_fault" in refused.value.scopes, refused.value.scopes
    assert refused.value.expires_at > 0, refused.value.expires_at

    # Positive control: the refusal is THIS row's doing and nothing else. Once it is
    # released, the identical lifecycle acquire must succeed — so the negative leg above
    # cannot be passing because lifecycle acquires are broken outright.
    leases.release(cfg, granted[0].lease_id, OWNER)
    allowed = leases.acquire(cfg, VM, ["lifecycle"], requester)
    assert allowed, "the lifecycle acquire must be permitted once no fault row is live"


def test_a_live_network_fault_path_lease_refuses_a_foreign_lifecycle_call_row(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The call-row path carries the same reverse exclusion as acquire.

    Every lease-gated lifecycle tool call goes through `vm_lock`, which inserts
    its own call row via `leases.begin_call_row`. The `elif scope == LIFECYCLE`
    arm there is the PRODUCTION enforcement of "a live VM-scoped fault lease
    blocks lifecycle work": the `acquire`-path arm pinned above never runs on
    this path. Phase 4.6 finding FC-6: nothing pinned it — deleting the arm
    left the whole selected suite green.

    The requester is a different agent from the fault holder (the lease model
    never lets an identity block itself), and the positive control releases the
    fault row and repeats the call-row insert so the negative leg cannot be
    passing because lifecycle call rows are refused outright.
    """
    cfg = _cfg(tmp_path)
    _store(monkeypatch, cfg)
    path_key = f"native_hyperv_bandwidth:vm:{VM}:nic-a"
    requester = "review-callrow-requester"

    granted = leases.acquire(cfg, path_key, ["network_fault"], OWNER)
    assert granted, "the fault-side lease must be granted before its blocking power is tested"

    with pytest.raises(leases.LeaseConflict) as refused:
        leases.begin_call_row(cfg, VM, "lifecycle", False, requester)
    assert refused.value.holder_agent == OWNER, refused.value.holder_agent
    assert "network_fault" in refused.value.scopes, refused.value.scopes

    leases.release(cfg, granted[0].lease_id, OWNER)
    row_key, _token = leases.begin_call_row(cfg, VM, "lifecycle", False, requester)
    assert row_key, "the lifecycle call row must be inserted once no fault row is live"


def test_build_service_registers_the_default_cleanup_provider(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """build_service must wire the fault service as the default cleanup provider.

    AC22's clear-before-delete consult only works in production when
    `build_service` calls `agent_isolation.register_default_cleanup_provider`;
    C22 registers the provider BY HAND, so nothing else would notice if the
    registration line were deleted. Phase 4.6 finding FC-7: deleting it left
    the whole selected suite green, and `hyperv_vm_remove` would then delete a
    VM that still carries an applied profile.
    """
    from hyperv_mcp import agent_isolation, credentials, guestexec

    cfg = _cfg(tmp_path)
    cfg.network_fault.windivert_templates = {
        "safe": {"guest_id": VM, "fixture_id": "fixture-safe", "approved": True, "bounded": True}
    }
    monkeypatch.setattr(credentials, "resolve_guest", lambda **_kwargs: object())
    monkeypatch.setattr(guestexec, "guest_run_ps", lambda *_a, **_k: {"ok": True})
    agent_isolation.clear_default_cleanup_provider()
    try:
        service = networkfault.build_service(cfg, environ={})
        resolved = agent_isolation.resolve_cleanup_provider(cfg)
        assert resolved is service, (
            "resolve_cleanup_provider must return the build_service-constructed fault service "
            "when a backend is configured; a None here means AC22's clear-before-delete "
            "consult is dead in production")
    finally:
        # The provider registry is module-global; clear it so this test cannot
        # leak a stale service into another test's registry lookup.
        agent_isolation.clear_default_cleanup_provider()
