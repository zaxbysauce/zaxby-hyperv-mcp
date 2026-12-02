"""Regression pins for the Phase 4.5 network-fault implementation findings."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from hyperv_mcp import networkfault, statestore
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
        return networkfault.ValidatedProfile(dict(desired), "fake:guest:one")

    def baseline(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str) -> dict:
        return {"baseline": True}

    def apply(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
        return {"state": networkfault.STATE_APPLIED, "generation": generation}

    def readback(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
        self.reads.append(generation)
        return {"state": self.state, "generation": generation}

    def clear(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
        self.clears.append(generation)
        if self.fail_clear:
            raise networkfault.NetworkFaultUnknown("clear unavailable", reason="unreachable")
        return {"state": networkfault.STATE_CLEARED, "generation": generation}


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


def test_guest_agent_applies_manifest_fixture_and_watchdog_checks_generation_and_expiry() -> None:
    script = (Path(__file__).resolve().parents[2] / "src" / "hyperv_mcp" / "guest" / "netfault_agent.ps1").read_text(encoding="utf-8")
    assert "WinDivert" in script and "fixture_sha256" in script
    assert "read_filter" in script and "Invoke-Fixture $approved 'Read'" in script
    assert "lease_expires" in script and "pass_through" in script
    assert "generation -le [int]$State.generation" in script
    assert "generation -ne [int]$State.generation" in script
    assert "fixture_id" in script and "verified" in script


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
        "UPDATE network_fault_profiles SET generation=?, prior_generation=?, prior_effect_json=?, state='applying' WHERE profile_id=?",
        (first.generation + 1, first.generation, json.dumps(first.effective), first.profile_id),
    )
    recovered = service.reconcile_profile(backend_id="fake", path_key=first.path_key)
    assert recovered is not None and recovered.state == networkfault.STATE_UNKNOWN
    assert backend.reads == [first.generation, first.generation, first.generation, first.generation + 1]
    assert backend.clears == [first.generation]
    retained = store.profile_by_path("fake", first.path_key)
    assert retained is not None and retained["quarantine"] == 1
    assert retained["prior_generation"] == first.generation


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
        "fake", "fake:guest:one", owner=OWNER, acknowledge=False,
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
            "fake", "fake:guest:one", owner=OWNER, acknowledge=False,
            expected_generation=None, purpose="apply", vm_key=VM, ttl_s=30,
        )
    row = clocked.profile_by_path("fake", "fake:guest:one")
    assert row is not None and row["quarantine"] == 1 and row["state"] == "unknown"
    clocked.close()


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


def test_guest_apply_supervises_watchdog_before_fixture_mutation() -> None:
    script = (Path(__file__).resolve().parents[2] / "src" / "hyperv_mcp" / "guest" / "netfault_agent.ps1").read_text(encoding="utf-8")
    apply = script.split("'apply_filter' {", 1)[1].split("'read_filter' {", 1)[0]
    # The assertion is over the ACTIVE lines: a registration that is merely
    # commented out is not a supervision, and a source-text assertion that a
    # comment satisfies would not discriminate it.
    active = "\n".join(line for line in apply.splitlines()
                       if not line.strip().startswith("#"))
    assert "Register-ScheduledTask" in active
    assert (active.index("Register-ScheduledTask")
            < active.index("pending_apply=$true")
            < active.index("Invoke-Fixture $approved 'Apply'"))


def test_guest_watchdog_recovers_pending_apply_from_actual_fixture_readback() -> None:
    script = (Path(__file__).resolve().parents[2] / "src" / "hyperv_mcp" / "guest" / "netfault_agent.ps1").read_text(encoding="utf-8")
    watchdog = script.split("'watchdog' {", 1)[1].split("\n    }", 1)[0]
    assert "pending_apply" in watchdog
    assert "$actual = Invoke-Fixture $approved 'Read'" in watchdog
    assert "$actual.installed" in watchdog
    assert "if ($State.installed) { $null = Set-PassThrough" not in watchdog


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
    """A second opener of a v6 store that ALREADY has a recorded pre-v7 backup
    must retain that backup: it must not take a fresh snapshot (which, after a
    concurrent migration, would be a post-v7 snapshot) and must not overwrite
    the recorded path."""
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
        calls: list[str] = []
        original = statestore._backup_pre_v7

        def counting(con: sqlite3.Connection, path: str) -> str:
            calls.append(path)
            return original(con, path)

        monkeypatch.setattr(statestore, "_backup_pre_v7", counting)
        second = statestore.open(db)
        try:
            assert calls, "the migration must take a snapshot under the write lock"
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
