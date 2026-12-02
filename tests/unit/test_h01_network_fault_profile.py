"""Issue #102 acceptance checks — the shared network-fault profile lifecycle.

ACs carried (01-issue-summary.md):
  AC1  test_apply_and_clear_refuse_without_network_fault_policy_or_confirm
  AC2  test_native_bandwidth_rejects_invalid_bounds_ambiguous_adapter_and_management_os

RED at base, GREEN after the implementation lands. The RED signature for this
whole file is the file's absence at the base commit (pytest exit 4,
``ERROR: file or directory not found``), not an assertion failure; after the
implementation lands every check in this file must pass as written.

What is faked: the destructive-policy switch (a plain dataclass field), the
host PowerShell seam (a recording fake), and TIME (an injected clock handed
to ``statestore.Store(path, clock=...)`` through the ``statestore.store_for``
seam, the repo's established injectable clock). No time.sleep, no PowerShell,
no network, no Hyper-V host.
"""

from __future__ import annotations

import dataclasses
from dataclasses import replace

from hyperv_mcp import networkfault, policy, statestore
from hyperv_mcp.config import Config, DestructivePolicy

VM = "e953c649-1234-5678-9abc-def012345678"
OTHER_VM = "11111111-2222-3333-4444-555555555555"
OWNER = "agent-a"

#: A cap inside the documented range of any sane bandwidth limit.
CAP_IN_RANGE = 100_000_000
#: Above any plausible documented maximum.
CAP_TOO_LARGE = 10 ** 15


class _Clock:
    """Deterministic wall clock for ``statestore.Store(path, clock=...)``."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


def _cfg(tmp_path, *, network_fault: bool = True,
         require_confirm: bool = True) -> Config:
    cfg = Config(
        allowed_vm_patterns=["*"],
        state_db_path=str(tmp_path / "state.db"),
    )
    cfg.destructive.require_confirm = require_confirm
    cfg.destructive.network_fault = network_fault
    return cfg


def _clock_store(monkeypatch, cfg: Config, clock: _Clock) -> statestore.Store:
    """Hand every cfg-driven caller a Store whose clock is ``clock``."""
    statestore.open(cfg.state_db_path).close()
    store = statestore.Store(cfg.state_db_path, clock=clock)
    monkeypatch.setattr(statestore, "store_for", lambda c, environ=None: store)
    return store


def _policy_denied(fn, *args, **kwargs) -> str:
    """The ``PolicyDenied`` category of a refused call.

    The manual form (rather than ``pytest.raises``) puts the AC label on the
    DID-NOT-RAISE path, so a missing refusal reads as this check's own
    failure instead of an anonymous error.
    """
    try:
        fn(*args, **kwargs)
    except policy.PolicyDenied as exc:
        return exc.category
    raise AssertionError(
        "the call was NOT refused by policy (expected policy.PolicyDenied)")


def _refusal(fn, *args, **kwargs) -> tuple[str, str]:
    """(exception class name, reason slug) of a refused network-fault call."""
    try:
        fn(*args, **kwargs)
    except networkfault.NetworkFaultError as exc:
        return type(exc).__name__, exc.reason
    raise AssertionError(
        "the call was NOT refused (expected a networkfault.NetworkFaultError)")


class _FakeBackend:
    """A minimal backend: it records the calls the lifecycle made."""

    backend_id = "fake"

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.effective: dict = {"state": "cleared"}

    def validate(self, desired, *, request):
        self.calls.append("validate")
        return networkfault.ValidatedProfile(
            desired=dict(desired), path_key="fake:path:1", shared=False)

    def baseline(self, desired, *, request, path_key):
        self.calls.append("baseline")
        return {"state": "cleared"}

    def apply(self, desired, *, request, path_key, generation):
        self.calls.append("apply")
        self.effective = {"state": "applied", "value": desired.get("value")}
        return dict(self.effective)

    def readback(self, desired, *, request, path_key, generation):
        self.calls.append("readback")
        return dict(self.effective)

    def clear(self, desired, *, request, path_key, generation):
        self.calls.append("clear")
        self.effective = {"state": "cleared"}
        return dict(self.effective)


class _FakeHost:
    """The native backend's host seam: an adapter inventory and mutations."""

    def __init__(self, adapters: dict) -> None:
        self._adapters = adapters
        self.calls: list[str] = []
        self.mutations: list[tuple] = []
        self.bandwidth: dict = {}

    def adapters(self, vm_key):
        self.calls.append("adapters")
        return list(self._adapters.get(vm_key, []))

    def read_bandwidth(self, vm_key, adapter_id):
        self.calls.append("read_bandwidth")
        return {"bits_per_s": self.bandwidth.get((vm_key, adapter_id))}

    def write_bandwidth(self, vm_key, adapter_id, bits_per_s):
        self.calls.append("write_bandwidth")
        self.mutations.append((vm_key, adapter_id, bits_per_s))
        if bits_per_s is None:
            self.bandwidth.pop((vm_key, adapter_id), None)
        else:
            self.bandwidth[(vm_key, adapter_id)] = bits_per_s
        return {}


def test_apply_and_clear_refuse_without_network_fault_policy_or_confirm(
        tmp_path, monkeypatch):
    """AC1 — apply and clear need the network_fault destructive category AND
    an explicit confirmation; status stays a light read and a refused call
    writes no durable profile row.

    The refusal is the repo's own ``policy.PolicyDenied``: the category-off
    refusal names ``destructive:network_fault`` and the missing-confirmation
    refusal names ``confirm`` — the two shapes ``policy.require_destructive``
    already produces.
    """
    assert "network_fault" in {
        f.name for f in dataclasses.fields(DestructivePolicy)
    }, "DestructivePolicy must declare the network_fault destructive category"

    cfg = _cfg(tmp_path, network_fault=False)
    _clock_store(monkeypatch, cfg, _Clock())
    backend = _FakeBackend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})

    request = networkfault.FaultRequest(
        backend_id="fake", vm_key=VM, owner=OWNER,
        desired={"value": 1}, confirm=True)

    # (1) the category is off: refused before the backend is touched, and no
    #     durable profile row is written.
    category = _policy_denied(service.apply, request)
    assert category == "destructive:network_fault", (
        f"the category-off refusal must name destructive:network_fault, got "
        f"{category!r}")
    assert backend.calls == [], (
        f"a refused apply must not reach the backend, got {backend.calls}")
    assert service.status(backend_id="fake") == [], (
        "a refused apply must not write a durable profile row")

    # (2) the category is on but the explicit confirmation is missing.
    cfg.destructive.network_fault = True
    category = _policy_denied(service.apply, replace(request, confirm=False))
    assert category == "confirm", (
        f"the missing-confirmation refusal must name confirm, got {category!r}")
    assert backend.calls == [], (
        f"a refused apply must not reach the backend, got {backend.calls}")
    assert service.status(backend_id="fake") == [], (
        "a refused apply must not write a durable profile row")

    # (3) status stays readable with the category OFF and no confirmation.
    cfg.destructive.network_fault = False
    assert service.status(backend_id="fake") == [], (
        "status must stay a light read that is never gated")

    # (4) with the category on and an explicit confirmation the apply lands,
    #     which is what makes the emptiness assertions above non-vacuous.
    cfg.destructive.network_fault = True
    profile = service.apply(request)
    assert profile.state == "applied", (
        f"a permitted apply must land applied, got {profile.state!r}")
    assert profile.owner == OWNER
    assert profile.generation >= 1
    listed = service.status(backend_id="fake")
    assert len(listed) == 1, f"expected exactly one durable profile row, got {listed}"
    assert listed[0].profile_id == profile.profile_id

    # (5) clear is gated exactly like apply.
    cfg.destructive.network_fault = False
    category = _policy_denied(
        service.clear, backend_id="fake", path_key=profile.path_key,
        owner=OWNER, generation=profile.generation, confirm=True)
    assert category == "destructive:network_fault", (
        f"the category-off clear refusal must name destructive:network_fault, "
        f"got {category!r}")
    assert service.status(backend_id="fake")[0].state == "applied", (
        "a refused clear must leave the profile applied")

    category = _policy_denied(
        service.clear, backend_id="fake", path_key=profile.path_key,
        owner=OWNER, generation=profile.generation, confirm=False)
    assert category == "confirm", (
        f"the missing-confirmation clear refusal must name confirm, got "
        f"{category!r}")
    assert service.status(backend_id="fake")[0].state == "applied", (
        "a refused clear must leave the profile applied")

    cfg.destructive.network_fault = True
    cleared = service.clear(backend_id="fake", path_key=profile.path_key,
                            owner=OWNER, generation=profile.generation,
                            confirm=True)
    assert cleared.state == "cleared", (
        f"a permitted clear must land cleared, got {cleared.state!r}")


def test_native_bandwidth_rejects_invalid_bounds_ambiguous_adapter_and_management_os(
        tmp_path, monkeypatch):
    """AC2 — the native backend rejects an out-of-range cap, an ambiguous
    adapter selection and a ManagementOS/non-guest target BEFORE it mutates
    the host, and names the reason.

    The bounds legs are decided locally: they must not touch the host seam at
    all. The adapter legs are decided from the adapter inventory, so they may
    read it — but they must never write.
    """
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    host = _FakeHost({
        VM: [
            {"adapter_id": "nic-a", "name": "nic-a"},
            {"adapter_id": "nic-b", "name": "nic-b"},
            {"adapter_id": "mgmt", "name": "Management OS",
             "is_management_os": True},
        ],
    })
    backend = networkfault.NativeBandwidthBackend(host=host)
    service = networkfault.NetworkFaultService(
        cfg, backends={"native_hyperv_bandwidth": backend})

    def _apply(desired, vm_key=VM):
        return service.apply(networkfault.FaultRequest(
            backend_id="native_hyperv_bandwidth", vm_key=vm_key, owner=OWNER,
            desired=desired, confirm=True))

    # (1) a cap below the documented range.
    assert _refusal(_apply, {"adapter_id": "nic-a", "bits_per_s": 0}) == (
        "NetworkFaultInvalid", "invalid_bounds")
    assert host.calls == [], (
        f"an out-of-range cap must be rejected before any host call, got "
        f"{host.calls}")

    # (2) a cap above the documented range.
    assert _refusal(_apply, {"adapter_id": "nic-a",
                              "bits_per_s": CAP_TOO_LARGE}) == (
        "NetworkFaultInvalid", "invalid_bounds")
    assert host.calls == [], (
        f"an out-of-range cap must be rejected before any host call, got "
        f"{host.calls}")

    # (3) an ambiguous adapter selection: the VM carries two guest adapters
    #     and the caller named none.
    assert _refusal(_apply, {"bits_per_s": CAP_IN_RANGE}) == (
        "NetworkFaultInvalid", "ambiguous_target")
    assert host.mutations == [], (
        f"an ambiguous adapter must be rejected before any host mutation, got "
        f"{host.mutations}")

    # (4) the ManagementOS adapter is out of scope.
    assert _refusal(_apply, {"adapter_id": "mgmt",
                              "bits_per_s": CAP_IN_RANGE}) == (
        "NetworkFaultInvalid", "invalid_target")
    assert host.mutations == [], (
        f"a ManagementOS target must be rejected before any host mutation, "
        f"got {host.mutations}")

    # (5) a target that is not a guest VM at all.
    assert _refusal(_apply, {"adapter_id": "nic-a",
                              "bits_per_s": CAP_IN_RANGE},
                    vm_key=OTHER_VM) == (
        "NetworkFaultInvalid", "invalid_target")
    assert host.mutations == [], (
        f"a non-guest target must be rejected before any host mutation, got "
        f"{host.mutations}")

    # (6) the positive control: a permitted cap lands, so the refusals above
    #     are the bounds/target rules and not a blanket refusal.
    profile = _apply({"adapter_id": "nic-a", "bits_per_s": CAP_IN_RANGE})
    assert profile.state == "applied", (
        f"a permitted native cap must land applied, got {profile.state!r}")
    assert profile.effective.get("bits_per_s") == CAP_IN_RANGE, (
        f"the effective readback must carry the applied cap, got "
        f"{profile.effective}")
    assert host.mutations == [(VM, "nic-a", CAP_IN_RANGE)], (
        f"exactly one host mutation was expected, got {host.mutations}")
