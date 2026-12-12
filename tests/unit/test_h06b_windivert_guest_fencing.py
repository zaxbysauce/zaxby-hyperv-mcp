"""Issue #178 DELTA acceptance checks (AC8, AC9) — the production guest path
must refuse a lifecycle conflict AS a conflict, and the guest segment of the
windivert path key must be case-folded at every fence consumer.

RED at ce18779, GREEN after the fix (the fix is NOT written yet: these checks
are frozen BEFORE it, so every node below fails at base for the DEFECT's own
reason and names the criterion it belongs to).

What is faked, and ONLY this:
  - TIME: an injected clock on the durable store (statestore.Store(path, clock=)).
  - The destructive-policy switches (plain dataclass fields).
  - The HOST seams of the guest call (AC8): VM resolution
    (vmident.resolve), credential resolution (credentials.resolve_guest) and
    the guest transport itself (guestexec._run_inner).  AC8 drives the REAL
    WinDivertBackend -> WinDivertAgentClient -> _GuestTransport ->
    guestexec.guest_run_ps -> vmlocks.vm_lock chain, because the defect IS in
    that chain: the vm_lock is the fence under test and is NOT faked.
  - The guest-agent seam (AC9): the out-of-process agent the backend calls.
    The backend, its template validation and its path-key format
    ("windivert:guest:<guest_id>") are the repo's own.

What is the repo's own: the lease machinery (leases), the durable store
(statestore), the service (networkfault.NetworkFaultService) and the WinDivert
backend (networkfault.WinDivertBackend).

No time.sleep, no PowerShell, no network, no Hyper-V host.
"""

from __future__ import annotations

from pathlib import Path

from hyperv_mcp import credentials, guestexec, leases, networkfault, statestore, vmident, vmlocks
from hyperv_mcp.config import Config

VM_UPPER = "E953C649-1234-5678-9ABC-DEF012345678"
VM_LOWER = VM_UPPER.lower()
GUEST_PATH_UPPER = f"windivert:guest:{VM_UPPER}"
GUEST_PATH_LOWER = f"windivert:guest:{VM_LOWER}"
TEMPLATE_ID = "t1"
LIFECYCLE_HOLDER = "agent-lifecycle"
FAULT_OWNER = "agent-fault"

_ROOT = Path(__file__).resolve().parents[2]


class _Clock:
    """Deterministic wall clock for ``statestore.Store(path, clock=...)``."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now


def _assert_tree_under_test() -> None:
    """The imported package must be the tree this file lives in."""
    module = Path(networkfault.__file__).resolve()
    src = (_ROOT / "src").resolve()
    assert src in module.parents, (
        f"AC8/AC10: the imported hyperv_mcp must come from the tree under test ({src}), got {module}")


def _cfg(tmp_path) -> Config:
    cfg = Config(
        allowed_vm_patterns=["*"],
        state_db_path=str(tmp_path / "state.db"),
    )
    cfg.destructive.require_confirm = True
    cfg.destructive.network_fault = True
    cfg.destructive.elevated_exec = True
    return cfg


def _clock_store(monkeypatch, cfg: Config, clock: _Clock) -> statestore.Store:
    statestore.open(cfg.state_db_path).close()
    store = statestore.Store(cfg.state_db_path, clock=clock)
    monkeypatch.setattr(statestore, "store_for", lambda c, environ=None: store)
    return store


# -- AC9: the production guest chain -----------------------------------------

def _real_guest_service(cfg: Config, guest_id: str = VM_UPPER) -> networkfault.NetworkFaultService:
    """The production chain: WinDivertBackend -> WinDivertAgentClient -> _GuestTransport."""
    cfg.network_fault.windivert_templates = {
        TEMPLATE_ID: {"guest_id": guest_id, "fixture_id": "fx1", "bounded": True,
                      "approved": True, "shared_guest": False},
    }
    transport = networkfault._GuestTransport(cfg, cfg.network_fault, {})
    backend = networkfault.WinDivertBackend(
        agent=networkfault.WinDivertAgentClient(transport),
        templates={TEMPLATE_ID: networkfault.WinDivertTemplate(
            template_id=TEMPLATE_ID, guest_id=guest_id, fixture_id="fx1",
            bounded=True, approved=True, shared_guest=False)},
    )
    return networkfault.NetworkFaultService(cfg, backends={"windivert": backend})


def _neutralize_host(monkeypatch) -> None:
    """The ONLY host-touching seams of the guest call.  The vm_lock — the fence
    under test — is deliberately NOT faked."""

    def _resolve(cfg, vm_name="", vm_id=""):
        # vmident resolves to the LOWERCASE CIM GUID (vmident.py:125); the
        # fake mirrors that canonical form exactly.
        return vmident.VMRef(id=str(vm_id).lower(), name="guest-vm")

    monkeypatch.setattr(vmident, "resolve", _resolve)
    monkeypatch.setattr(
        credentials, "resolve_guest",
        lambda *args, **kwargs: credentials.CredentialSet(username="u", password="p"))

    def _no_host(cfg, vm_id, inner_script, cred, timeout_ms, elevated,
                 vm_name="", session_role="guest"):
        raise AssertionError("AC9: the guest execution must not reach the host transport")

    monkeypatch.setattr(guestexec, "_run_inner", _no_host)


def _wire_lock_store(monkeypatch, cfg: Config) -> None:
    """The cross-process half of vm_lock: the store provider, the scope
    resolver and the agent resolver (vmlocks.set_store_provider and friends).
    Without the provider, vm_lock writes no call row and consults no lease."""
    monkeypatch.setattr(vmlocks, "_store_provider", lambda: cfg)
    monkeypatch.setattr(vmlocks, "_scope_for_tool", lambda: "network_fault")
    monkeypatch.setattr(vmlocks, "_agent_resolver", lambda: FAULT_OWNER)


def _guest_fault_request() -> networkfault.FaultRequest:
    return networkfault.FaultRequest(
        backend_id="windivert", vm_key="", owner=FAULT_OWNER,
        desired={"template_id": TEMPLATE_ID}, confirm=True, ttl_s=60)


def test_guest_apply_translates_lifecycle_lease_conflict(tmp_path, monkeypatch):
    """AC8 — a lifecycle LEASE held by another agent on the guest's VM must
    make the production guest apply refuse with reason=conflict: the vm_lock's
    LeaseConflict must not be swallowed by the attestation's catch-all and
    re-labelled unsupported_capability.
    RED at base, GREEN after the fix."""
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    _wire_lock_store(monkeypatch, cfg)
    _neutralize_host(monkeypatch)
    service = _real_guest_service(cfg)
    leases.acquire(cfg, VM_LOWER, ["lifecycle"], LIFECYCLE_HOLDER)
    try:
        service.apply(_guest_fault_request())
    except networkfault.NetworkFaultConflict as exc:
        assert exc.reason == "conflict", (
            "AC9: production guest apply must translate a lifecycle conflict to "
            f"reason=conflict, got reason={exc.reason!r}")
        assert "LeaseConflict" not in str(exc) and "VMBusy" not in str(exc), (
            f"AC9: the conflict refusal must be cause-neutral, got message {str(exc)!r}")
        return
    except networkfault.NetworkFaultError as exc:
        raise AssertionError(
            "AC9: production guest apply must translate a lifecycle conflict to "
            f"reason=conflict, got reason={exc.reason!r} class={type(exc).__name__}") from exc
    raise AssertionError(
        "AC9: production guest apply must refuse while another agent's lifecycle "
        "lease is held on the guest's VM")


def test_guest_apply_translates_lifecycle_call_row_busy(tmp_path, monkeypatch):
    """AC8 — a lifecycle CALL ROW held by another agent on the guest's VM must
    make the production guest apply refuse with reason=conflict: the vm_lock's
    VMBusy must not be swallowed by the attestation's catch-all and re-labelled
    unsupported_capability.
    RED at base, GREEN after the fix."""
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    _wire_lock_store(monkeypatch, cfg)
    _neutralize_host(monkeypatch)
    service = _real_guest_service(cfg)
    leases.begin_call_row(cfg, VM_LOWER, "lifecycle", True, LIFECYCLE_HOLDER)
    leases.reset_call_scope()
    try:
        service.apply(_guest_fault_request())
    except networkfault.NetworkFaultConflict as exc:
        assert exc.reason == "conflict", (
            "AC9 (call-row busy): production guest apply must translate a lifecycle conflict to "
            f"reason=conflict, got reason={exc.reason!r}")
        assert "LeaseConflict" not in str(exc) and "VMBusy" not in str(exc), (
            f"AC9: the conflict refusal must be cause-neutral, got message {str(exc)!r}")
        return
    except networkfault.NetworkFaultError as exc:
        raise AssertionError(
            "AC9 (call-row busy): production guest apply must translate a lifecycle conflict to "
            f"reason=conflict, got reason={exc.reason!r} class={type(exc).__name__}") from exc
    raise AssertionError(
        "AC9 (call-row busy): production guest apply must refuse while another agent's lifecycle "
        "call row is held on the guest's VM")


# -- AC10: the guest segment of the path key is case-folded -------------------

class _GuestAgent:
    """The guest-agent seam: the out-of-process agent WinDivertBackend calls.
    The backend, its template validation and its path-key format are the
    repo's own."""

    def __init__(self) -> None:
        self.installed = False
        self.calls: list[str] = []

    def attestation(self) -> dict:
        self.calls.append("attestation")
        return {"verified": True, "admin": True,
                "version": networkfault.WinDivertBackend.REQUIRED_VERSION}

    def apply_filter(self, *, template_id: str, generation: int, fixture_id: str) -> dict:
        self.calls.append("apply_filter")
        self.installed = True
        return {"installed": True, "generation": generation}

    def read_filter(self, *, template_id: str, generation: int, ttl_s: int = 60) -> dict:
        self.calls.append("read_filter")
        return {"installed": self.installed, "generation": generation,
                "pass_through": not self.installed}

    def clear_filter(self, *, template_id: str, generation: int, fixture_id: str = "") -> dict:
        self.calls.append("clear_filter")
        self.installed = False
        return {"installed": False, "generation": generation}


def _guest_service(cfg: Config, templates: dict[str, str]) -> networkfault.NetworkFaultService:
    """templates: template id -> guest id.  The REAL WinDivertBackend builds
    the path key ("windivert:guest:<guest_id>") from the template."""
    cfg.network_fault.windivert_templates = {
        tid: {"guest_id": gid, "fixture_id": f"fx-{tid}", "bounded": True,
              "approved": True, "shared_guest": False}
        for tid, gid in templates.items()
    }
    backend = networkfault.WinDivertBackend(
        agent=_GuestAgent(),
        templates={tid: networkfault.WinDivertTemplate(
            template_id=tid, guest_id=gid, fixture_id=f"fx-{tid}",
            bounded=True, approved=True, shared_guest=False)
            for tid, gid in templates.items()},
    )
    return networkfault.NetworkFaultService(cfg, backends={"windivert": backend})


def _seed_profile(store: statestore.Store, path_key: str, *, owner: str = FAULT_OWNER) -> None:
    """An ACTUAL stored guest profile row (the store's own claim API)."""
    claim = store.profile_claim_path(
        "windivert", path_key, owner=owner, acknowledge=False,
        expected_generation=None, purpose="apply", vm_key="", ttl_s=60)
    store.profile_finalize(
        claim["profile_id"], claim["claim_id"], claim["generation"], "cleared",
        desired={"template_id": TEMPLATE_ID}, baseline={}, effective={},
        expires_at=store.now() + 60, quarantine=False)


def test_guest_fence_acquire_reverse_folds_guest_segment(tmp_path, monkeypatch):
    """AC9 — the lifecycle arm of the lease API must refuse while a
    network_fault row keyed on an UPPER-CASE guest segment names the same VM
    the lifecycle identity (the lowercase canonical GUID) names.
    RED at base, GREEN after the fix."""
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    leases.acquire(cfg, GUEST_PATH_UPPER, ["network_fault"], FAULT_OWNER)
    try:
        leases.acquire(cfg, VM_LOWER, ["lifecycle"], LIFECYCLE_HOLDER)
    except leases.LeaseConflict:
        return
    raise AssertionError(
        "AC10 (acquire): the lifecycle lease must be refused while a guest-scoped fault row "
        "names the same VM in a different case")


def test_guest_fence_forward_call_row_folds_guest_segment(tmp_path, monkeypatch):
    """AC9 — a network_fault CALL ROW on an UPPER-CASE guest path key must be
    refused while a lifecycle row is held on the lowercase VM identity.
    RED at base, GREEN after the fix."""
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    leases.acquire(cfg, VM_LOWER, ["lifecycle"], LIFECYCLE_HOLDER)
    try:
        leases.begin_call_row(cfg, GUEST_PATH_UPPER, "network_fault", False, FAULT_OWNER)
    except leases.LeaseConflict:
        return
    finally:
        leases.reset_call_scope()
    raise AssertionError(
        "AC10 (forward): a network_fault call row on a guest-scoped path key must be refused "
        "while a lifecycle row is held on the VM the guest_id names")


def test_guest_fence_reverse_call_row_folds_guest_segment(tmp_path, monkeypatch):
    """AC9 — a lifecycle CALL ROW on the lowercase VM identity must be refused
    while a network_fault call row on an UPPER-CASE guest path key names the
    same VM.
    RED at base, GREEN after the fix."""
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    leases.begin_call_row(cfg, GUEST_PATH_UPPER, "network_fault", False, FAULT_OWNER)
    leases.reset_call_scope()
    try:
        leases.begin_call_row(cfg, VM_LOWER, "lifecycle", True, LIFECYCLE_HOLDER)
    except (leases.LeaseConflict, vmlocks.VMBusy):
        return
    finally:
        leases.reset_call_scope()
    raise AssertionError(
        "AC10 (reverse-row): a lifecycle call row must be refused while a guest-scoped fault call "
        "row names the same VM in a different case")


def test_guest_fence_apply_gate_folds_guest_segment(tmp_path, monkeypatch):
    """AC9 — the service's guest apply gate must refuse an UPPER-CASE manifest
    guest_id while a lifecycle lease is held on the lowercase VM identity, and
    it must refuse BEFORE any fault path lease attempt or durable write.
    RED at base, GREEN after the fix."""
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    store = _clock_store(monkeypatch, cfg, _Clock())
    service = _guest_service(cfg, {TEMPLATE_ID: VM_UPPER})
    leases.acquire(cfg, VM_LOWER, ["lifecycle"], LIFECYCLE_HOLDER)
    acquires: list[tuple] = []
    original_acquire = leases.acquire

    def _spy_acquire(cfg_, vm_key, wanted, agent, **kwargs):
        acquires.append((vm_key, tuple(wanted)))
        return original_acquire(cfg_, vm_key, wanted, agent, **kwargs)

    monkeypatch.setattr(leases, "acquire", _spy_acquire)
    try:
        service.apply(_guest_fault_request())
    except networkfault.NetworkFaultConflict as exc:
        assert exc.reason == "conflict", (
            "AC10: the guest-scoped apply gate must refuse with reason=conflict, "
            f"got reason={exc.reason!r}")
    else:
        raise AssertionError(
            "AC10 (apply-gate): the guest-scoped apply gate must refuse an upper-case manifest "
            "guest_id while a lifecycle lease is held on the VM it names")
    assert not acquires, (
        "AC10: the apply gate must refuse before any fault path lease attempt")
    assert store.profile_by_path("windivert", GUEST_PATH_UPPER) is None, (
        "AC10: the refused apply must not write a durable profile row")


def test_guest_fault_apply_keeps_one_profile_identity(tmp_path, monkeypatch):
    """AC9 — a guest apply whose guest_id differs only in case from a stored
    profile must resolve to the STORED key: no second profile, and the
    generation sequence continues instead of restarting.
    RED at base, GREEN after the fix."""
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    store = _clock_store(monkeypatch, cfg, _Clock())
    service = _guest_service(cfg, {TEMPLATE_ID: VM_UPPER, "t2": VM_LOWER})
    _seed_profile(store, GUEST_PATH_UPPER)
    profile = service.apply(networkfault.FaultRequest(
        backend_id="windivert", vm_key="", owner=FAULT_OWNER,
        desired={"template_id": "t2"}, confirm=True, ttl_s=60))
    rows = store.profile_list(backend_id="windivert")
    assert len(rows) == 1, (
        "AC10 (identity): a different-case guest apply must not create a second profile, got "
        f"{len(rows)} stored profiles")
    assert profile.path_key == GUEST_PATH_UPPER, (
        "AC10: a different-case guest apply must resolve to the stored profile key, "
        f"got path_key {profile.path_key!r}")
    assert profile.generation == 2, (
        "AC10: a different-case guest apply must not reset the generation sequence, "
        f"got generation {profile.generation}")


def test_guest_fault_apply_fails_closed_on_ambiguous_case_variants(tmp_path, monkeypatch):
    """AC9 — two stored guest profiles that differ only in case are AMBIGUOUS:
    the apply must fail closed (NetworkFaultConflict) before any write, never
    pick one of them.
    RED at base, GREEN after the fix."""
    _assert_tree_under_test()
    cfg = _cfg(tmp_path)
    store = _clock_store(monkeypatch, cfg, _Clock())
    service = _guest_service(cfg, {TEMPLATE_ID: VM_UPPER})
    _seed_profile(store, GUEST_PATH_UPPER)
    _seed_profile(store, GUEST_PATH_LOWER)
    try:
        service.apply(_guest_fault_request())
    except networkfault.NetworkFaultConflict as exc:
        assert exc.reason, "AC10: the ambiguous refusal must carry a machine-readable reason"
    else:
        raise AssertionError(
            "AC10 (ambiguous): an apply must fail closed when two stored guest profiles differ "
            "only in case")
    rows = store.profile_list(backend_id="windivert")
    assert len(rows) == 2, (
        "AC10: the ambiguous apply must not write a third profile, got "
        f"{len(rows)} stored profiles")
    assert sorted(int(row["generation"]) for row in rows) == [1, 1], (
        "AC10: the ambiguous apply must fail closed before it advances any "
        f"generation, got the highest generation "
        f"{max(int(row['generation']) for row in rows)}")
