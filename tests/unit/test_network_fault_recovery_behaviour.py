"""Behavioural regressions for guest and host network-fault recovery."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from hyperv_mcp import auditlog, networkfault, statestore
from hyperv_mcp.config import Config

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / "src" / "hyperv_mcp" / "guest" / "netfault_agent.ps1"
VM = "e953c649-1234-5678-9abc-def012345678"
OWNER = "recovery-owner"

_PS_COMPAT = r"""
param([string]$AgentPath, [string]$Method, [string]$Payload)
# Spies for the scheduled-task registration.  The guest must schedule the
# watchdog BEFORE it mutates the fixture, so the harness records both events in
# ONE ordered log; the test then reads the order out of that log.  A source-text
# assertion cannot do this: it is satisfied by a COMMENTED-OUT registration.
function New-ScheduledTaskAction {
    param([string]$Execute, [string]$Argument)
    return @{ Execute = $Execute; Argument = $Argument }
}
function New-ScheduledTaskTrigger {
    param([switch]$Once, $At, $RepetitionInterval, $RepetitionDuration)
    return @{ Once = [bool]$Once; At = $At }
}
function Register-ScheduledTask {
    param([string]$TaskName, $Action, $Trigger, [string]$RunLevel, [string]$User, [switch]$Force)
    Add-Content -LiteralPath $env:HYPERV_MCP_PROBE_ORDER_LOG -Value ('register:' + $TaskName)
}
try {
    & $AgentPath -Method $Method -Payload $Payload
    if (-not $?) { exit 1 }
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
"""


@pytest.fixture(scope="module")
def powershell() -> str:
    executable = shutil.which("powershell.exe")
    if executable is None:
        pytest.skip("Windows PowerShell is not installed")
    return executable


def _stage_guest(
    tmp_path: Path, fixture_state: dict[str, Any], state: dict[str, Any],
) -> tuple[Path, Path]:
    data = tmp_path / "ProgramData"
    app = data / "HyperV-Mcp"
    app.mkdir(parents=True)
    fixture_state_path = app / "fixture.json"
    fixture_state_path.write_text(json.dumps(fixture_state), encoding="utf-8")
    fixture_script = app / "fixture.ps1"
    fixture_script.write_text(
        """param([string]$Action, [string]$FixtureId)
$statePath = '__FIXTURE_STATE__'
$agentStatePath = Join-Path $env:ProgramData 'HyperV-Mcp\\network-fault-state.json'
$agentState = Get-Content -Raw -LiteralPath $agentStatePath | ConvertFrom-Json
Add-Content -LiteralPath $env:HYPERV_MCP_PROBE_ORDER_LOG -Value ('fixture:' + $Action + ':pending=' + [string]$agentState.pending_apply + ':generation=' + [string]$agentState.generation)
$actual = Get-Content -Raw -LiteralPath $statePath | ConvertFrom-Json
if ($Action -eq 'Clear') {
    $actual = [ordered]@{ installed=$false; generation=$null; pass_through=$true; cleared=$true }
    [System.IO.File]::WriteAllText($statePath, (ConvertTo-Json -InputObject $actual -Compress))
} else {
    $actual = [ordered]@{ installed=[bool]$actual.installed; generation=$actual.generation; pass_through=[bool]$actual.pass_through }
}
$actual | ConvertTo-Json -Compress
""".replace("__FIXTURE_STATE__", str(fixture_state_path).replace("'", "''")),
        encoding="utf-8",
    )
    digest = hashlib.sha256(fixture_script.read_bytes()).hexdigest()
    manifest_path = app / "network-fault-manifest.json"
    manifest_path.write_text(json.dumps({"safe": {
        "approved": True, "bounded": True, "fixture_id": "fixture-safe", "guest_id": VM,
        "filter_path": str(fixture_script), "fixture_sha256": digest,
    }}), encoding="utf-8")
    state_path = app / "network-fault-state.json"
    state_path.write_text(json.dumps(state), encoding="utf-8")
    (tmp_path / "run-agent.ps1").write_text(_PS_COMPAT, encoding="utf-8")
    return data, state_path


def _invoke_guest(
    powershell: str, tmp_path: Path, data: Path, method: str,
    payload: dict[str, Any] | None = None,
) -> subprocess.CompletedProcess[str]:
    manifest = data / "HyperV-Mcp" / "network-fault-manifest.json"
    env = os.environ.copy()
    # os.environ on Windows stores the key as PROGRAMDATA (uppercase); an
    # override assigned as "ProgramData" creates a SECOND case-variant key,
    # and the resulting duplicate lines in the child's environment block make
    # PowerShell 5.1's case-insensitive lookup return the machine value (or a
    # misaligned neighbour) on Python 3.10, which broke every guest-agent test
    # on the 3.10 CI leg. Override under the key's existing case instead.
    for key in list(env):
        if key.upper() == "PROGRAMDATA":
            env[key] = str(data)
            break
    env["HYPERV_MCP_PROBE_ORDER_LOG"] = str(tmp_path / "order.log")
    env["HYPERV_MCP_NETFAULT_MANIFEST_SHA256"] = hashlib.sha256(manifest.read_bytes()).hexdigest()
    return subprocess.run(
        [powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-File", str(tmp_path / "run-agent.ps1"), "-AgentPath", str(AGENT),
         "-Method", method, "-Payload", json.dumps(payload or {}, separators=(",", ":"))],
        capture_output=True, text=True, env=env, timeout=20, check=False,
    )


def _guest_fixture(
    tmp_path: Path, fixture: dict[str, Any], state: dict[str, Any],
) -> tuple[Path, Path]:
    return _stage_guest(tmp_path, fixture, state)


def _state(generation: int = 7, **changes: Any) -> dict[str, Any]:
    value: dict[str, Any] = {
        "template_id": "safe", "generation": generation, "fixture_id": "fixture-safe",
        "pending_apply": False, "pending_since": 0, "installed": True,
        "pass_through": False, "lease_expires": int(time.time()) + 3600,
        "ttl_expires": int(time.time()) + 3600,
    }
    value.update(changes)
    return value


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def test_apply_registers_the_watchdog_before_it_mutates_the_fixture(
    powershell: str, tmp_path: Path,
) -> None:
    """The guest must schedule the watchdog BEFORE it mutates the fixture.

    A crash between the fixture mutation and the registration would leave an
    impaired guest with no supervisor, so the registration has to come first.
    The assertion is BEHAVIOURAL: the staged harness spies on the
    scheduled-task registration and on the fixture mutation and records both in
    ONE ordered log, and this test reads the order out of that log.  A
    source-text assertion cannot express this property, and one that merely
    searched for the text would be satisfied by a COMMENTED-OUT registration.
    """
    data, _ = _guest_fixture(
        tmp_path, {"installed": False, "generation": None, "pass_through": True},
        _state(generation=7, installed=False, pending_apply=False),
    )
    result = _invoke_guest(
        powershell, tmp_path, data, "apply_filter",
        {"template_id": "safe", "fixture_id": "fixture-safe", "generation": 8,
         "ttl_s": 600, "attestation": {"verified": True}},
    )

    assert result.returncode == 0, result.stdout + result.stderr
    order = (tmp_path / "order.log").read_text(encoding="utf-8").splitlines()
    registration = "register:HyperV-Mcp-NetworkFault-Watchdog"
    apply = "fixture:Apply:pending=True:generation=8"
    assert registration in order, order
    assert apply in order, order
    assert order.index(registration) < order.index(apply), order


def test_apply_persists_the_pending_state_before_it_mutates_the_fixture(
    powershell: str, tmp_path: Path,
) -> None:
    data, _ = _guest_fixture(
        tmp_path, {"installed": False, "generation": None, "pass_through": True},
        _state(generation=7, installed=False, pending_apply=False),
    )
    result = _invoke_guest(
        powershell, tmp_path, data, "apply_filter",
        {"template_id": "safe", "fixture_id": "fixture-safe", "generation": 8,
         "ttl_s": 600, "attestation": {"verified": True}},
    )

    assert result.returncode == 0, result.stdout + result.stderr
    order = (tmp_path / "order.log").read_text(encoding="utf-8").splitlines()
    assert "fixture:Apply:pending=True:generation=8" in order, order


def test_stale_pending_apply_clears_owned_fixture_and_persists(powershell: str, tmp_path: Path) -> None:
    data, state_path = _guest_fixture(
        tmp_path, {"installed": True, "generation": 7, "pass_through": False},
        _state(pending_apply=True, pending_since=int(time.time()) - 180),
    )
    result = _invoke_guest(powershell, tmp_path, data, "watchdog")

    assert result.returncode == 0, result.stderr
    fixture = _read_json(data / "HyperV-Mcp" / "fixture.json")
    assert fixture["installed"] is False
    assert fixture["generation"] is None
    assert fixture["pass_through"] is True
    saved = _read_json(state_path)
    assert saved["pending_apply"] is False
    assert saved["installed"] is False and saved["pass_through"] is True


def test_fresh_pending_apply_is_left_pending_for_later_recovery(
    powershell: str, tmp_path: Path,
) -> None:
    data, state_path = _guest_fixture(
        tmp_path, {"installed": True, "generation": 7, "pass_through": False},
        _state(installed=False, pass_through=True, pending_apply=True,
               pending_since=int(time.time()) - 5),
    )
    result = _invoke_guest(powershell, tmp_path, data, "watchdog")

    assert result.returncode == 0, result.stderr
    assert _read_json(data / "HyperV-Mcp" / "fixture.json") == {
        "installed": True, "generation": 7, "pass_through": False,
    }
    saved = _read_json(state_path)
    assert saved["pending_apply"] is True
    assert saved["installed"] is False
    assert json.loads(result.stdout.strip().splitlines()[-1])["installed"] is False


def test_expiry_preserves_installed_foreign_generation(powershell: str, tmp_path: Path) -> None:
    fixture = {"installed": True, "generation": 8, "pass_through": False}
    data, _ = _guest_fixture(tmp_path, fixture, _state(lease_expires=0, ttl_expires=0))
    result = _invoke_guest(powershell, tmp_path, data, "watchdog")

    assert result.returncode == 0, result.stderr
    assert _read_json(data / "HyperV-Mcp" / "fixture.json") == fixture


def test_read_filter_reports_fixture_generation(powershell: str, tmp_path: Path) -> None:
    data, _ = _guest_fixture(
        tmp_path, {"installed": True, "generation": 8, "pass_through": False}, _state(generation=7),
    )
    result = _invoke_guest(powershell, tmp_path, data, "read_filter", {"template_id": "safe"})

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.strip().splitlines()[-1])["generation"] == 8


def test_clear_filter_refuses_fixture_generation_mismatch(powershell: str, tmp_path: Path) -> None:
    fixture = {"installed": True, "generation": 8, "pass_through": False}
    data, _ = _guest_fixture(tmp_path, fixture, _state(generation=7))
    result = _invoke_guest(
        powershell, tmp_path, data, "clear_filter", {"template_id": "safe", "generation": 7},
    )

    assert result.returncode != 0
    assert _read_json(data / "HyperV-Mcp" / "fixture.json") == fixture


class _Clock:
    def __init__(self) -> None:
        self.now = 1_700_000_000.0

    def __call__(self) -> float:
        return self.now


def _cfg(tmp_path: Path) -> Config:
    cfg = Config(allowed_vm_patterns=["*"], state_db_path=str(tmp_path / "state.db"))
    cfg.destructive.network_fault = True
    cfg.destructive.require_confirm = True
    return cfg


class _Agent:
    def __init__(self, *, unreachable_attestation: bool = False,
                 fixture: dict[str, Any] | None = None) -> None:
        self.unreachable_attestation = unreachable_attestation
        self.attestations = 0
        self.reads = 0
        self.clears = 0
        self.fixture = fixture if fixture is not None else {"installed": False, "generation": None}

    def attestation(self) -> dict[str, Any]:
        self.attestations += 1
        if self.unreachable_attestation:
            raise OSError("guest is unreachable")
        return {"verified": True, "admin": True, "version": "2.2.0", "guest_id": VM}

    def apply_filter(self, *, template_id: str, generation: int, fixture_id: str) -> dict[str, Any]:
        self.fixture.update(installed=True, generation=generation)
        return {"installed": True, "generation": generation, "pass_through": False}

    def read_filter(self, *, template_id: str, generation: int) -> dict[str, Any]:
        self.reads += 1
        installed = bool(self.fixture.get("installed"))
        return {"installed": installed, "generation": self.fixture.get("generation"),
                "pass_through": not installed}

    def clear_filter(self, *, template_id: str, generation: int) -> dict[str, Any]:
        self.clears += 1
        if self.fixture.get("generation") != generation:
            raise ValueError("stale generation")
        self.fixture.update(installed=False, generation=None)
        return {"cleared": True}


def _windivert_service(cfg: Config, agent: _Agent) -> networkfault.NetworkFaultService:
    template = networkfault.WinDivertTemplate("safe", VM, "fixture-safe")
    backend = networkfault.WinDivertBackend(agent=agent, templates={"safe": template})
    return networkfault.NetworkFaultService(cfg, backends={"windivert": backend})


def _store(monkeypatch: pytest.MonkeyPatch, cfg: Config) -> statestore.Store:
    statestore.open(str(cfg.state_db_path)).close()
    store = statestore.Store(str(cfg.state_db_path), clock=_Clock())
    monkeypatch.setattr(statestore, "store_for", lambda *_args, **_kwargs: store)
    return store


def _apply_request() -> networkfault.FaultRequest:
    return networkfault.FaultRequest(
        backend_id="windivert", vm_key=VM, owner=OWNER, desired={"template_id": "safe"},
        confirm=True, ttl_s=60,
    )


def test_fresh_windivert_backend_attests_on_cache_miss_to_recover_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    fixture: dict[str, Any] = {"installed": False, "generation": None}
    profile = _windivert_service(cfg, _Agent(fixture=fixture)).apply(_apply_request())
    restarted_agent = _Agent(fixture=fixture)
    restarted = _windivert_service(cfg, restarted_agent)

    recovered = restarted.reconcile_profile(backend_id="windivert", path_key=profile.path_key)

    assert recovered is not None and recovered.state == networkfault.STATE_APPLIED
    assert restarted_agent.attestations == 1 and restarted_agent.reads >= 1
    assert restarted_agent.clears == 0
    row = store.profile_by_path("windivert", profile.path_key)
    assert row is not None and row["state"] == networkfault.STATE_APPLIED


def test_unreachable_attestation_miss_keeps_unknown_quarantine_without_clear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    fixture: dict[str, Any] = {"installed": False, "generation": None}
    profile = _windivert_service(cfg, _Agent(fixture=fixture)).apply(_apply_request())
    restarted_agent = _Agent(unreachable_attestation=True, fixture=fixture)
    restarted = _windivert_service(cfg, restarted_agent)

    recovered = restarted.reconcile_profile(backend_id="windivert", path_key=profile.path_key)

    assert recovered is not None and recovered.state == networkfault.STATE_UNKNOWN
    assert restarted_agent.attestations == 1 and restarted_agent.clears == 0
    row = store.profile_by_path("windivert", profile.path_key)
    assert row is not None and row["state"] == networkfault.STATE_UNKNOWN and row["quarantine"] == 1


class _UnknownReadbackBackend:
    path_kind = "guest"

    def __init__(self) -> None:
        self.state = networkfault.STATE_APPLIED
        self.clears: list[int] = []

    def validate(self, desired: dict, *, request: networkfault.FaultRequest) -> networkfault.ValidatedProfile:
        return networkfault.ValidatedProfile(dict(desired), "fake:guest:unknown")

    def baseline(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str) -> dict:
        return {"pass_through": True}

    def apply(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
        return {"state": networkfault.STATE_APPLIED, "generation": generation}

    def readback(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
        return {"state": self.state, "generation": generation}

    def clear(self, desired: dict, *, request: networkfault.FaultRequest, path_key: str, generation: int) -> dict:
        self.clears.append(generation)
        return {"state": networkfault.STATE_CLEARED}


def test_unknown_readback_never_blindly_clears_on_clear_or_expire(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    backend = _UnknownReadbackBackend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})
    request = networkfault.FaultRequest(
        backend_id="fake", vm_key=VM, owner=OWNER, desired={"template_id": "safe"},
        confirm=True, ttl_s=60,
    )
    profile = service.apply(request)
    backend.state = networkfault.STATE_UNKNOWN

    cleared = service.clear(
        backend_id=profile.backend_id, path_key=profile.path_key, owner=OWNER,
        generation=profile.generation, confirm=True,
    )
    assert cleared.state == networkfault.STATE_UNKNOWN and backend.clears == []
    assert store.profile_by_path("fake", profile.path_key)["quarantine"] == 1

    clock = store._clock
    assert isinstance(clock, _Clock)
    clock.now += 61
    expired = service.expire()
    assert expired and expired[-1].state == networkfault.STATE_UNKNOWN
    assert backend.clears == []
    assert store.profile_by_path("fake", profile.path_key)["quarantine"] == 1


def test_fixture_generation_mismatch_is_unknown_and_host_does_not_clear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    fixture: dict[str, Any] = {"installed": False, "generation": None}
    profile = _windivert_service(cfg, _Agent(fixture=fixture)).apply(_apply_request())
    fixture["generation"] = profile.generation + 1
    restarted_agent = _Agent(fixture=fixture)
    restarted = _windivert_service(cfg, restarted_agent)

    recovered = restarted.reconcile_profile(backend_id="windivert", path_key=profile.path_key)

    assert recovered is not None and recovered.state == networkfault.STATE_UNKNOWN
    assert restarted_agent.clears == 0
    assert fixture == {"installed": True, "generation": profile.generation + 1}
    row = store.profile_by_path("windivert", profile.path_key)
    assert row is not None and row["state"] == networkfault.STATE_UNKNOWN and row["quarantine"] == 1


def test_watchdog_skips_cleared_profile_and_preserves_cleared_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _cfg(tmp_path)
    store = _store(monkeypatch, cfg)
    fixture: dict[str, Any] = {"installed": False, "generation": None}
    service = _windivert_service(cfg, _Agent(fixture=fixture))
    applied = service.apply(_apply_request())
    cleared = service.clear(
        backend_id=applied.backend_id, path_key=applied.path_key, owner=OWNER,
        generation=applied.generation, confirm=True,
    )
    assert cleared.state == networkfault.STATE_CLEARED

    class StopLoop(Exception):
        pass

    monkeypatch.setattr(Config, "load", staticmethod(lambda: cfg))
    monkeypatch.setattr(networkfault.credentials, "init", lambda _cfg: None)
    monkeypatch.setattr(networkfault.pswindows, "init", lambda *_args: None)
    monkeypatch.setattr(auditlog, "init", lambda _cfg: None)
    monkeypatch.setattr(networkfault, "build_service", lambda _cfg: service)
    monkeypatch.setattr(networkfault.time, "sleep", lambda _interval: (_ for _ in ()).throw(StopLoop()))

    with pytest.raises(StopLoop):
        networkfault.watchdog_main()

    row = store.profile_by_path("windivert", applied.path_key)
    assert row is not None and row["state"] == networkfault.STATE_CLEARED
    assert row["quarantine"] == 0


class _NativeHost:
    """The native backend's host seam: an adapter inventory and a bandwidth cap.

    Two adapters on ONE VM give two independent native paths, so a test can
    hold one of them busy and still show that the other is recovered.
    """

    def __init__(self, adapters: dict[str, list[dict[str, str]]]) -> None:
        self._adapters = adapters
        self.bandwidth: dict[tuple[str, str], int | None] = {}

    def adapters(self, vm_key: str) -> list[dict[str, str]]:
        return list(self._adapters.get(vm_key, []))

    def read_bandwidth(self, vm_key: str, adapter_id: str) -> dict[str, Any]:
        return {"bits_per_s": self.bandwidth.get((vm_key, adapter_id))}

    def write_bandwidth(self, vm_key: str, adapter_id: str,
                        bits_per_s: int | None) -> dict[str, Any]:
        if bits_per_s is None:
            self.bandwidth.pop((vm_key, adapter_id), None)
        else:
            self.bandwidth[(vm_key, adapter_id)] = bits_per_s
        return {}


def test_watchdog_treats_a_live_profile_reservation_as_a_retryable_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A live store reservation is a retryable skip, not a fatal error.

    The watchdog owns expiry and reconciliation from durable state, so a
    profile another caller is mutating RIGHT NOW must not stop it.  The
    contention is reported as the DOMAIN's conflict - so every per-profile
    handler skips it and the next sweep retries it - and the OTHER profile is
    still recovered in the same sweep.

    The store raises its own `StateStoreError` for a live reservation.  That
    error is a sibling of the domain's `NetworkFaultError`, not a subclass, so
    if the recovery path lets it escape the watchdog dies on an ordinary
    concurrent mutation and strands every other profile.
    """
    cfg = _cfg(tmp_path)
    clock = _Clock()
    statestore.open(str(cfg.state_db_path)).close()
    store = statestore.Store(str(cfg.state_db_path), clock=clock)
    monkeypatch.setattr(statestore, "store_for", lambda *_args, **_kwargs: store)

    host = _NativeHost({VM: [{"adapter_id": "nic-a"}, {"adapter_id": "nic-b"}]})
    baseline = 5_000_000
    host.bandwidth[(VM, "nic-a")] = baseline
    host.bandwidth[(VM, "nic-b")] = baseline
    backend = networkfault.NativeBandwidthBackend(host=host)
    service = networkfault.NetworkFaultService(
        cfg, backends={"native_hyperv_bandwidth": backend})

    def _apply(adapter_id: str, bits_per_s: int) -> networkfault.NetworkFaultProfile:
        return service.apply(networkfault.FaultRequest(
            backend_id="native_hyperv_bandwidth", vm_key=VM, owner=OWNER,
            desired={"adapter_id": adapter_id, "bits_per_s": bits_per_s},
            confirm=True, ttl_s=60))

    busy = _apply("nic-a", 1_000_000)
    other = _apply("nic-b", 2_000_000)

    # Another caller holds a LIVE reservation on the busy profile's path and
    # has not finalized it.
    store.profile_claim_path(
        "native_hyperv_bandwidth", busy.path_key, owner=OWNER, acknowledge=False,
        expected_generation=None, purpose="expire", vm_key=VM, ttl_s=300)

    # Both profiles are now expired, so the watchdog wants to recover them.
    clock.now += 120

    # The contention is the DOMAIN's conflict, so every per-profile handler
    # skips it.  If the store's own error escaped instead, this call would
    # raise `StateStoreError`, which is NOT a `NetworkFaultError`.
    with pytest.raises(networkfault.NetworkFaultError):
        service.reconcile_profile(
            backend_id="native_hyperv_bandwidth", path_key=busy.path_key)

    class StopLoop(Exception):
        pass

    monkeypatch.setattr(Config, "load", staticmethod(lambda: cfg))
    monkeypatch.setattr(networkfault.credentials, "init", lambda _cfg: None)
    monkeypatch.setattr(networkfault.pswindows, "init", lambda *_args: None)
    monkeypatch.setattr(auditlog, "init", lambda _cfg: None)
    monkeypatch.setattr(networkfault, "build_service", lambda _cfg: service)
    monkeypatch.setattr(networkfault.time, "sleep",
                        lambda _interval: (_ for _ in ()).throw(StopLoop()))

    # The watchdog survives the busy profile and completes a sweep.
    with pytest.raises(StopLoop):
        networkfault.watchdog_main()

    # The busy profile was SKIPPED, not recovered and not corrupted.
    busy_row = store.profile_by_path("native_hyperv_bandwidth", busy.path_key)
    assert busy_row is not None
    assert busy_row["state"] != networkfault.STATE_CLEARED
    assert host.bandwidth[(VM, "nic-a")] == 1_000_000

    # The OTHER profile was still recovered in the same sweep.
    other_row = store.profile_by_path("native_hyperv_bandwidth", other.path_key)
    assert other_row is not None and other_row["state"] == networkfault.STATE_CLEARED
    assert host.bandwidth[(VM, "nic-b")] == baseline
