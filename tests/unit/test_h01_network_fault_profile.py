"""Issue #102 acceptance checks — the shared network-fault profile lifecycle.

ACs carried (01-issue-summary.md):
  AC1  test_apply_and_clear_refuse_without_network_fault_policy_or_confirm
  AC2  test_native_bandwidth_rejects_invalid_bounds_ambiguous_adapter_and_management_os
  AC3  test_apply_persists_generation_and_requires_actual_readback
  AC4  test_shared_vm_requires_profile_acknowledgement_while_isolated_vms_can_differ
  AC5  test_watchdog_fences_stale_generation_and_preserves_unknown_state
  AC6  test_vm_removal_clears_owned_profile_before_delete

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

from hyperv_mcp import agent_isolation, leases, networkfault, policy, statestore
from hyperv_mcp.config import Config, DestructivePolicy

VM = "e953c649-1234-5678-9abc-def012345678"
OTHER_VM = "11111111-2222-3333-4444-555555555555"
VM_C = "33333333-4444-5555-6666-777777777777"
VM_D = "44444444-5555-6666-7777-888888888888"
VM_E = "55555555-6666-7777-8888-999999999999"
OWNER = "agent-a"
#: The peer agent on a shared VM.
OWNER_B = "agent-b"
#: A foreign agent that only ever holds a lease.
OWNER_C = "agent-c"

#: A cap inside the documented range of any sane bandwidth limit.
CAP_IN_RANGE = 100_000_000
#: Above any plausible documented maximum.
CAP_TOO_LARGE = 10 ** 15
#: The cap the VM carried BEFORE a profile was applied: the baseline that a
#: clear must restore.
BASELINE_CAP = 200_000_000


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


class _FaultyHost(_FakeHost):
    """``_FakeHost`` plus the failure modes the recovery legs need.

    The base fake answers every call. This one can lose the host on a read
    (the backend must then report UNKNOWN, never an assumed success), reject
    a write, and enforce a host-side ceiling BELOW the requested cap, so the
    adapter's real readback differs from what the caller asked for.

    ``read_fail_after`` arms a per-adapter read failure: the named adapter
    answers that many reads and then goes silent, so a test can let the
    baseline capture through and lose only the CONFIRMATION readback.
    """

    def __init__(self, adapters: dict) -> None:
        super().__init__(adapters)
        self.reads: dict = {}
        self.read_fails = False
        self.write_fails = False
        self.max_bits_per_s: int | None = None
        self.read_fail_after: dict = {}

    def read_bandwidth(self, vm_key, adapter_id):
        key = (vm_key, adapter_id)
        self.reads[key] = self.reads.get(key, 0) + 1
        self.calls.append("read_bandwidth")
        allowed = self.read_fail_after.get(key)
        if self.read_fails or (allowed is not None and self.reads[key] > allowed):
            raise RuntimeError("the Hyper-V host did not answer the readback")
        return {"bits_per_s": self.bandwidth.get(key)}

    def write_bandwidth(self, vm_key, adapter_id, bits_per_s):
        if self.write_fails:
            self.calls.append("write_bandwidth")
            raise RuntimeError("the Hyper-V host rejected the bandwidth write")
        stored = bits_per_s
        if stored is not None and self.max_bits_per_s is not None:
            stored = min(stored, self.max_bits_per_s)
        result = super().write_bandwidth(vm_key, adapter_id, stored)
        if self.mutations:
            # The mutation log records what the CALLER asked for; the stored
            # value is the host's ceiling, not the request.
            self.mutations[-1] = (vm_key, adapter_id, bits_per_s)
        return result


def _native_service(cfg: Config, host, *, shared_vms=()):
    """The native backend behind the real service, plus the backend itself."""
    backend = networkfault.NativeBandwidthBackend(host=host, shared_vms=shared_vms)
    service = networkfault.NetworkFaultService(
        cfg, backends={"native_hyperv_bandwidth": backend})
    return service, backend


def _native_request(vm_key=VM, adapter_id="nic-a", *, owner=OWNER,
                    acknowledge=False, confirm=True, ttl_s=None,
                    bits_per_s=CAP_IN_RANGE):
    return networkfault.FaultRequest(
        backend_id="native_hyperv_bandwidth", vm_key=vm_key, owner=owner,
        desired={"adapter_id": adapter_id, "bits_per_s": bits_per_s},
        confirm=confirm, acknowledge=acknowledge, ttl_s=ttl_s)


def _assert_tree_under_test() -> None:
    """The lifecycle under test must be THIS tree, not an installed copy.

    The repo's pytest configuration puts ``src`` first on ``sys.path``
    (``pythonpath = ["src"]``); this guard proves it for the module the
    checks actually run, so a stale installed copy can never make these
    checks pass against code that is not under test.
    """
    import pathlib

    repo_root = pathlib.Path(__file__).resolve().parents[2]
    module = pathlib.Path(networkfault.__file__).resolve()
    assert module.is_relative_to(repo_root), (
        f"the network-fault module must come from the tree under test, got "
        f"{module} (repo root {repo_root})")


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


def test_apply_persists_generation_and_requires_actual_readback(
        tmp_path, monkeypatch):
    """AC3 — the apply needs the network_fault lease, persists the captured
    baseline and the generation, and reports the adapter's ACTUAL readback:
    a readback that cannot be confirmed is UNKNOWN, never an assumed success.
    """
    assert "network_fault" in leases.SCOPES, (
        f"the network-fault lease scope must be registered, got {leases.SCOPES}")

    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    host = _FaultyHost({
        VM: [{"adapter_id": "nic-a", "name": "nic-a"}],
        OTHER_VM: [{"adapter_id": "nic-b", "name": "nic-b"}],
        VM_C: [{"adapter_id": "nic-c", "name": "nic-c"}],
    })
    # The VM already carries a cap: that is the baseline the durable record
    # must keep and a later clear must restore.
    host.bandwidth[(VM, "nic-a")] = BASELINE_CAP
    service, backend = _native_service(cfg, host)

    # (1) the path is leased in the network_fault scope: a foreign holder of
    #     that lease blocks the apply before any host mutation, and no
    #     durable profile row is written.
    request = _native_request()
    path_key = backend.validate(dict(request.desired), request=request).path_key
    held = leases.acquire(cfg, path_key, ["network_fault"], OWNER_C)
    try:
        assert _refusal(service.apply, request) == (
            "NetworkFaultConflict", "conflict")
    finally:
        leases.release(cfg, held[0].lease_id, OWNER_C)
    assert host.mutations == [], (
        f"a lease-blocked apply must not mutate the host, got {host.mutations}")
    assert service.status(backend_id="native_hyperv_bandwidth", vm_key=VM) == [], (
        "a lease-blocked apply must not write a durable profile row")

    # (2) the permitted apply persists the baseline and the generation and
    #     reports the adapter readback.
    profile = service.apply(request)
    assert profile.state == "applied", (
        f"a permitted apply must land applied, got {profile.state!r}")
    assert profile.generation >= 1, (
        f"the applied profile must carry a generation, got {profile.generation}")
    assert profile.baseline["bits_per_s"] == BASELINE_CAP, (
        f"the captured baseline must be persisted, got {profile.baseline}")
    assert profile.baseline["adapter_id"] == "nic-a", (
        f"the captured baseline must name the adapter, got {profile.baseline}")
    assert profile.effective["bits_per_s"] == CAP_IN_RANGE, (
        f"the effective state must carry the adapter readback, got "
        f"{profile.effective}")
    assert profile.effective["state"] == "applied", (
        f"the readback must report the applied state, got {profile.effective}")
    assert host.mutations == [(VM, "nic-a", CAP_IN_RANGE)], (
        f"the apply must have written the requested cap once, got "
        f"{host.mutations}")

    # (3) the durable record — not just the returned object — carries the
    #     baseline, the generation and the readback: a fresh service over the
    #     same store reads them back.
    reborn = networkfault.NetworkFaultService(
        cfg, backends={"native_hyperv_bandwidth": backend})
    rows = reborn.status(backend_id="native_hyperv_bandwidth", vm_key=VM)
    assert len(rows) == 1, f"expected exactly one durable profile row, got {rows}"
    assert rows[0].generation == profile.generation, (
        f"the durable generation must be persisted, got {rows[0].generation} "
        f"after {profile.generation}")
    assert rows[0].baseline["bits_per_s"] == BASELINE_CAP, (
        f"the durable baseline must be persisted, got {rows[0].baseline}")
    assert rows[0].effective["bits_per_s"] == CAP_IN_RANGE, (
        f"the durable readback must be persisted, got {rows[0].effective}")

    # (4) an adapter that cannot reach the requested cap is reported with the
    #     value it ACTUALLY has, and never as an assumed success.
    host.max_bits_per_s = CAP_IN_RANGE // 2
    clamped = service.apply(_native_request(vm_key=OTHER_VM, adapter_id="nic-b"))
    assert clamped.effective["bits_per_s"] == CAP_IN_RANGE // 2, (
        f"the effective state must carry the adapter's ACTUAL cap, got "
        f"{clamped.effective}")
    assert clamped.effective["bits_per_s"] != CAP_IN_RANGE, (
        "the effective state must not report the requested cap the adapter "
        f"never reached, got {clamped.effective}")
    assert clamped.state == "unknown", (
        f"a readback that does not match the requested cap must be reported "
        f"unknown, got {clamped.state!r}")

    # (5) a readback the host cannot answer is UNKNOWN, and the durable
    #     record keeps that uncertainty for the watchdog to resolve. The
    #     baseline capture still answers; only the CONFIRMATION read is lost.
    host.max_bits_per_s = None
    host.read_fail_after[(VM_C, "nic-c")] = 1
    unknown = service.apply(_native_request(vm_key=VM_C, adapter_id="nic-c"))
    assert unknown.state == "unknown", (
        f"an unreadable adapter must be reported unknown, got {unknown.state!r}")
    assert unknown.effective.get("state") == "unknown", (
        f"the effective state must be reported unknown, got {unknown.effective}")
    assert host.bandwidth.get((VM_C, "nic-c")) == CAP_IN_RANGE, (
        "the write that landed must not be reported as a confirmed cap")
    durable = service.status(backend_id="native_hyperv_bandwidth", vm_key=VM_C)
    assert len(durable) == 1 and durable[0].state == "unknown", (
        f"the durable record must keep the unknown state, got {durable}")


def test_shared_vm_requires_profile_acknowledgement_while_isolated_vms_can_differ(
        tmp_path, monkeypatch):
    """AC4 — a shared VM carries ONE acknowledged profile with exclusive
    mutation; two isolated VMs carry distinct concurrent profiles.
    """
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    host = _FaultyHost({
        VM: [{"adapter_id": "nic-0", "name": "nic-0"}],
        OTHER_VM: [{"adapter_id": "nic-0", "name": "nic-0"}],
        VM_C: [{"adapter_id": "nic-0", "name": "nic-0"}],
    })
    # The operator declares the shared VM; the isolated VMs are not shared.
    # Every VM carries an adapter of the SAME name: a native path is the
    # (VM, adapter) pair, so an identity that forgot the VM would make the
    # isolated VMs collide on one profile.
    service, backend = _native_service(cfg, host, shared_vms=(VM,))

    # (1) the backend marks the shared VM as shared and the isolated VMs as
    #     not shared, and the two families are distinct paths.
    shared = backend.validate(
        {"adapter_id": "nic-0", "bits_per_s": CAP_IN_RANGE},
        request=_native_request(adapter_id="nic-0"))
    isolated = backend.validate(
        {"adapter_id": "nic-0", "bits_per_s": CAP_IN_RANGE},
        request=_native_request(vm_key=OTHER_VM, adapter_id="nic-0"))
    assert shared.shared is True, (
        f"the declared shared VM must be marked shared, got {shared}")
    assert isolated.shared is False, (
        f"an isolated VM must not be marked shared, got {isolated}")
    assert shared.path_key != isolated.path_key, (
        "a shared VM and an isolated VM must be distinct paths")

    # (2) agent A holds the shared VM's profile.
    first = service.apply(_native_request(adapter_id="nic-0"))
    assert first.state == "applied", (
        f"the shared-VM apply must land applied, got {first.state!r}")

    # (3) a second agent mutating the SAME shared VM without acknowledging
    #     the active profile is refused, and never writes the adapter.
    writes_before = len(host.mutations)
    assert _refusal(service.apply, _native_request(adapter_id="nic-0",
                                                   owner=OWNER_B)) == (
        "NetworkFaultConflict", "conflict")
    assert len(host.mutations) == writes_before, (
        f"a refused shared-VM mutation must not write the adapter, got "
        f"{host.mutations[writes_before:]}")
    assert service.status(backend_id="native_hyperv_bandwidth", vm_key=VM)[0].owner == OWNER, (
        "the refused second apply must not take the shared VM over")

    # (4) the acknowledged second agent DOES take the shared VM over: one
    #     profile remains, its generation advanced, and it is acknowledged.
    taken = service.apply(_native_request(adapter_id="nic-0", owner=OWNER_B,
                                          acknowledge=True))
    assert taken.state == "applied", (
        f"the acknowledged apply must land applied, got {taken.state!r}")
    assert taken.acknowledged is True, (
        "the takeover profile must record the acknowledgement")
    assert taken.owner == OWNER_B, (
        f"the takeover profile must be owned by the acknowledging agent, got "
        f"{taken.owner}")
    assert taken.generation > first.generation, (
        f"the takeover generation must advance, got {taken.generation} after "
        f"{first.generation}")
    shared_rows = [p for p in service.status(
        backend_id="native_hyperv_bandwidth", vm_key=VM)
        if p.path_key == first.path_key]
    assert len(shared_rows) == 1, (
        f"a shared VM must carry exactly one profile, got {shared_rows}")

    # (5) the isolated VMs: distinct concurrent profiles, no conflict.
    iso_a = service.apply(_native_request(vm_key=OTHER_VM, adapter_id="nic-0"))
    iso_b = service.apply(_native_request(vm_key=VM_C, adapter_id="nic-0",
                                          owner=OWNER_B))
    assert iso_a.path_key != iso_b.path_key, (
        "two isolated VMs must be two distinct paths")
    assert iso_a.state == "applied" and iso_b.state == "applied", (
        f"both isolated profiles must land applied, got {iso_a.state!r} and "
        f"{iso_b.state!r}")
    assert iso_a.path_key != taken.path_key, (
        "an isolated VM must not share the shared VM's path")
    live = {p.path_key for p in service.status(
        backend_id="native_hyperv_bandwidth")}
    assert iso_a.path_key in live and iso_b.path_key in live, (
        f"both isolated profiles must be recorded, got {sorted(live)}")
    assert len(live) == 3, (
        f"the shared VM and the two isolated VMs must be three profiles, got "
        f"{sorted(live)}")
    assert [m for m in host.mutations if m[0] == OTHER_VM] == [
        (OTHER_VM, "nic-0", CAP_IN_RANGE)], (
        f"the isolated VM must have been written exactly once, got "
        f"{host.mutations}")
    assert [m for m in host.mutations if m[0] == VM_C] == [
        (VM_C, "nic-0", CAP_IN_RANGE)], (
        f"the second isolated VM must have been written exactly once, got "
        f"{host.mutations}")
    assert {(vm, adapter) for vm, adapter, _bits in host.mutations} == {
        (VM, "nic-0"), (OTHER_VM, "nic-0"), (VM_C, "nic-0")}, (
        f"only the three selected adapters may be written, got "
        f"{host.mutations}")


def test_watchdog_fences_stale_generation_and_preserves_unknown_state(
        tmp_path, monkeypatch):
    """AC5 — the watchdog restores only the matching owner+generation, a
    stale-generation clear of newer state is refused, an unreachable backend
    is reported UNKNOWN while the newer record is preserved, and the
    emergency clear stays retryable.
    """
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    clock = _Clock()
    _clock_store(monkeypatch, cfg, clock)
    host = _FaultyHost({
        VM: [{"adapter_id": "nic-a", "name": "nic-a"}],
        OTHER_VM: [{"adapter_id": "nic-b", "name": "nic-b"}],
        VM_C: [{"adapter_id": "nic-c", "name": "nic-c"}],
        VM_D: [{"adapter_id": "nic-d", "name": "nic-d"}],
        VM_E: [{"adapter_id": "nic-e", "name": "nic-e"}],
    })
    # The third VM carried a cap before the profile: the watchdog must put it
    # back when it restores the baseline.
    host.bandwidth[(VM_C, "nic-c")] = BASELINE_CAP
    service, backend = _native_service(cfg, host)

    def _live(path_key):
        rows = [p for p in service.status(backend_id="native_hyperv_bandwidth")
                if p.path_key == path_key]
        assert len(rows) == 1, f"expected one profile on {path_key!r}, got {rows}"
        return rows[0]

    # (0) a controller crash DURING the apply: the write never lands, so the
    #     profile is UNKNOWN (never "applied") and the durable record keeps
    #     the uncertainty for the watchdog to resolve.
    host.write_fails = True
    crashed = service.apply(_native_request(vm_key=VM_E, adapter_id="nic-e",
                                            owner=OWNER, ttl_s=100))
    host.write_fails = False
    assert crashed.state == "unknown", (
        f"a crashed apply must be reported unknown, got {crashed.state!r}")
    assert crashed.effective.get("state") == "unknown", (
        f"the effective state must be reported unknown, got {crashed.effective}")
    crash_rows = service.status(backend_id="native_hyperv_bandwidth", vm_key=VM_E)
    assert len(crash_rows) == 1 and crash_rows[0].state == "unknown", (
        f"the crashed apply must leave one unknown durable record, got "
        f"{crash_rows}")

    # (1) agent A holds the profile; agent B takes it over with an explicit
    #     acknowledgement. BOTH generations are EXPIRED by the time the stale
    #     cleanup leg runs, so only the owner+generation fence can stop it.
    first = service.apply(_native_request(owner=OWNER, ttl_s=100))
    clock.advance(150.0)
    taken = service.apply(_native_request(owner=OWNER_B, acknowledge=True,
                                          ttl_s=100))
    assert taken.generation > first.generation, (
        f"the takeover generation must advance, got {taken.generation} after "
        f"{first.generation}")

    # (2) a stale cleanup leg must not remove the newer generation's cap.
    clock.advance(150.0)
    touched = service.expire(snapshot=[first])
    assert touched == [], (
        f"a stale cleanup must not clear anything, got {touched}")
    live = _live(taken.path_key)
    assert live.generation == taken.generation, (
        f"the live profile generation must be untouched, got {live.generation}")
    assert live.owner == OWNER_B, (
        f"the live profile owner must be untouched, got {live.owner}")
    assert live.state == "applied", (
        f"the newer profile must stay applied, got {live.state!r}")
    assert host.bandwidth.get((VM, "nic-a")) == CAP_IN_RANGE, (
        "the newer generation's cap must survive the stale cleanup")

    # (3) a stale clear by the PREVIOUS owner is fenced.
    assert _refusal(service.clear, backend_id="native_hyperv_bandwidth",
                    path_key=live.path_key, owner=OWNER,
                    generation=first.generation, confirm=True) == (
        "NetworkFaultConflict", "not_owner")
    assert _live(taken.path_key).state == "applied", (
        "a fenced clear must leave the newer profile applied")

    # (4) the SAME owner with a stale generation is fenced by the generation.
    iso = service.apply(_native_request(vm_key=OTHER_VM, adapter_id="nic-b",
                                        owner=OWNER, ttl_s=100))
    iso2 = service.apply(_native_request(vm_key=OTHER_VM, adapter_id="nic-b",
                                         owner=OWNER, ttl_s=100))
    assert iso2.generation > iso.generation, (
        f"the generation must advance on a re-apply, got {iso2.generation} "
        f"after {iso.generation}")
    assert _refusal(service.clear, backend_id="native_hyperv_bandwidth",
                    path_key=iso2.path_key, owner=OWNER,
                    generation=iso.generation, confirm=True) == (
        "NetworkFaultConflict", "stale_generation")
    assert _live(iso2.path_key).state == "applied", (
        "a generation-fenced clear must leave the newer generation applied")
    assert host.bandwidth.get((OTHER_VM, "nic-b")) == CAP_IN_RANGE, (
        "a fenced clear must not touch the adapter")

    # (5) the third profile is the watchdog's own restore case.
    restored = service.apply(_native_request(vm_key=VM_C, adapter_id="nic-c",
                                             owner=OWNER, ttl_s=100))
    assert restored.state == "applied", (
        f"the third profile must land applied, got {restored.state!r}")

    # (5b) a profile whose TTL is still live is NOT released by a watchdog
    #      sweep: expiry, not a sweep, is what ends a profile.
    unexpired = service.apply(_native_request(vm_key=VM_D, adapter_id="nic-d",
                                               owner=OWNER, ttl_s=3600))
    assert unexpired.state == "applied", (
        f"the long-lived profile must land applied, got {unexpired.state!r}")

    # (6) an unreachable backend at expiry is UNKNOWN, never cleared, and the
    #     newer durable record is preserved.
    clock.advance(400.0)
    host.read_fails = True
    service.expire()
    unknown = _live(taken.path_key)
    assert unknown.state == "unknown", (
        f"an unreachable backend must be reported unknown, got {unknown.state!r}")
    assert unknown.effective.get("state") == "unknown", (
        f"the effective state must be reported unknown, got {unknown.effective}")
    assert unknown.owner == OWNER_B and unknown.generation == taken.generation, (
        f"the newer durable record must be preserved, got {unknown}")
    assert host.bandwidth.get((VM, "nic-a")) == CAP_IN_RANGE, (
        "an unknown remote state must not be blindly cleared")

    # (7) the emergency clear stays retryable: while the backend is
    #     unreachable it reports UNKNOWN (never a false "cleared"), and the
    #     same clear succeeds once the backend answers again.
    still_unknown = service.clear(
        backend_id="native_hyperv_bandwidth", path_key=taken.path_key,
        owner=OWNER_B, generation=taken.generation, confirm=True)
    assert still_unknown.state == "unknown", (
        f"an unreachable backend must be reported unknown, got "
        f"{still_unknown.state!r}")
    host.read_fails = False
    retried = service.clear(
        backend_id="native_hyperv_bandwidth", path_key=taken.path_key,
        owner=OWNER_B, generation=taken.generation, confirm=True)
    assert retried.state == "cleared", (
        f"the retried emergency clear must land cleared, got {retried.state!r}")
    assert host.bandwidth.get((VM, "nic-a")) is None, (
        "the cleared profile must leave the adapter at its captured baseline")

    # (8) a RESTARTED watchdog reads the durable state and restores the
    #     baseline it holds — not a newer generation, and not a blind write.
    reborn = networkfault.NetworkFaultService(
        cfg, backends={"native_hyperv_bandwidth": backend})
    durable = reborn.status(backend_id="native_hyperv_bandwidth", vm_key=VM_C)
    assert len(durable) == 1, f"expected one durable row, got {durable}"
    assert durable[0].owner == OWNER, (
        f"the durable owner must survive the restart, got {durable[0].owner}")
    assert durable[0].generation == restored.generation, (
        f"the durable generation must survive the restart, got "
        f"{durable[0].generation} after {restored.generation}")
    assert durable[0].state == "unknown", (
        f"the durable uncertainty must survive the restart, got {durable[0].state}")
    reborn.expire()
    after_restart = reborn.status(backend_id="native_hyperv_bandwidth",
                                  vm_key=VM_C)[0]
    assert after_restart.state == "cleared", (
        f"the restarted watchdog must clear the expired profile, got "
        f"{after_restart.state!r}")
    assert host.bandwidth.get((VM_C, "nic-c")) == BASELINE_CAP, (
        "the restarted watchdog must restore the captured baseline, got "
        f"{host.bandwidth.get((VM_C, 'nic-c'))}")

    # (9) the watchdog leaves a profile whose TTL is still live alone.
    service.expire()
    still = _live(unexpired.path_key)
    assert still.state == "applied", (
        f"the watchdog must not clear a profile whose TTL is still live, got "
        f"{still.state!r}")
    assert host.bandwidth.get((VM_D, "nic-d")) == CAP_IN_RANGE, (
        "the watchdog must not touch an unexpired profile's adapter")


def test_vm_removal_clears_owned_profile_before_delete(tmp_path, monkeypatch):
    """AC6 — the VM removal consult invokes the fenced readback path, refuses
    (or reports UNKNOWN) while the cleanup cannot be proven, and permits the
    removal only after the owned profile is cleared and its baseline restored.
    """
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    host = _FaultyHost({
        VM: [{"adapter_id": "nic-a", "name": "nic-a"}],
        OTHER_VM: [{"adapter_id": "nic-b", "name": "nic-b"}],
    })
    # The VM carried a cap before the profile: the cleanup must put it back.
    host.bandwidth[(VM, "nic-a")] = BASELINE_CAP
    service, _backend = _native_service(cfg, host)

    # The shipped registration: the network-fault service IS the cleanup
    # provider the removal path consults.
    agent_isolation.register_default_cleanup_provider(service)
    try:
        # (1) an owned native profile exists on the VM.
        profile = service.apply(_native_request())
        assert profile.state == "applied", (
            f"the owned profile must land applied, got {profile.state!r}")

        # (2) while the profile may remain applied the removal is refused:
        #     the consult reports PENDING, reads the adapter back and does
        #     NOT blind-clear it.
        assert service.reconcile(VM) == agent_isolation.PENDING, (
            "a still-applied profile must be reported pending")
        reads_before = host.calls.count("read_bandwidth")
        writes_before = len(host.mutations)
        refused = False
        try:
            agent_isolation.reconcile_before_remove(cfg, VM)
        except agent_isolation.CleanupRefusal:
            refused = True
        assert refused, (
            "the VM removal path must be refused while an owned profile may "
            "remain applied")
        assert host.calls.count("read_bandwidth") > reads_before, (
            "the removal consult must read the adapter back")
        assert len(host.mutations) == writes_before, (
            f"the removal consult must not blind-clear the adapter, got "
            f"{host.mutations[writes_before:]}")
        assert host.bandwidth.get((VM, "nic-a")) == CAP_IN_RANGE, (
            "the refused consult must leave the applied cap in place")
        live = service.status(backend_id="native_hyperv_bandwidth", vm_key=VM)[0]
        assert live.owner == OWNER and live.generation == profile.generation, (
            f"the fenced consult must preserve the owned record, got {live}")

        # (3) an unreachable backend makes the cleanup unprovable: the
        #     consult reports UNKNOWN and refuses the removal.
        host.read_fails = True
        assert service.reconcile(VM) == agent_isolation.UNKNOWN, (
            "an unreachable backend must be reported unknown")
        refused = False
        try:
            agent_isolation.reconcile_before_remove(cfg, VM)
        except agent_isolation.CleanupRefusal:
            refused = True
        assert refused, (
            "the VM removal path must be refused while the cleanup cannot be "
            "proven")
        assert len(host.mutations) == writes_before, (
            "an unprovable cleanup must not mutate the adapter")
        host.read_fails = False

        # (4) after the fenced clear restored the baseline, the cleanup is
        #     proven and the removal may proceed.
        cleared = service.clear(backend_id="native_hyperv_bandwidth",
                                path_key=profile.path_key, owner=OWNER,
                                generation=profile.generation, confirm=True)
        assert cleared.state == "cleared", (
            f"the fenced clear must land cleared, got {cleared.state!r}")
        assert host.bandwidth.get((VM, "nic-a")) == BASELINE_CAP, (
            "the cleanup must restore the captured baseline, got "
            f"{host.bandwidth.get((VM, 'nic-a'))}")
        assert service.reconcile(VM) == agent_isolation.CLEAN, (
            "a proven cleanup must be reported clean")
        agent_isolation.reconcile_before_remove(cfg, VM)

        # (5) the control: a VM with no owned profile removes cleanly.
        assert service.reconcile(OTHER_VM) == agent_isolation.CLEAN, (
            "a VM without a profile must be reported clean")
        agent_isolation.reconcile_before_remove(cfg, OTHER_VM)
    finally:
        agent_isolation.clear_default_cleanup_provider(service)


def test_read_bandwidth_reads_bandwidth_setting_maximum_bandwidth(
        tmp_path, monkeypatch):
    """R1 regression — the native host reads the EFFECTIVE cap from
    ``BandwidthSetting.MaximumBandwidth``, not the raw ``MaximumBandwidth``
    property.

    ``Set-VMNetworkAdapter -MaximumBandwidth`` writes
    ``BandwidthSetting.MaximumBandwidth``; the raw property reads back null
    after an apply, so a service-level clear could not observe the cap and
    never reset it. This check binds the read to the authoritative effective
    value by capturing the generated PowerShell.
    """
    cfg = _cfg(tmp_path)
    host = networkfault.NativeBandwidthHost(cfg)
    captured: list[str] = []

    def _fake_run(script):
        captured.append(script)
        return {"bits_per_s": BASELINE_CAP}

    monkeypatch.setattr(host, "_run", _fake_run)
    result = host.read_bandwidth(VM, "nic-a")

    assert len(captured) == 1, (
        f"read_bandwidth must run exactly one host script, got {captured}")
    script = captured[0]
    assert "$a.BandwidthSetting.MaximumBandwidth" in script, (
        "read_bandwidth must read the effective cap from BandwidthSetting, "
        f"got {script}")
    assert result == {"bits_per_s": BASELINE_CAP}, (
        f"read_bandwidth must return the host's answer, got {result}")
