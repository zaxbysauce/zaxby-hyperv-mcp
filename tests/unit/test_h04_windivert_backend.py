"""Issue #105 acceptance checks — the optional managed guest-local WinDivert
backend.

ACs carried (01-issue-summary.md):
  AC13 test_windivert_refuses_without_verified_managed_guest_capability
  AC14 test_windivert_rejects_unbounded_or_caller_supplied_filters
  AC15 test_windivert_apply_is_fenced_and_readback_based
  AC16 test_windivert_shared_guest_requires_acknowledgement_and_isolated_guests_can_differ
  AC17 test_windivert_crash_reboot_and_unknown_state_fail_open_without_stale_clear

RED at base, GREEN after the implementation lands. The RED signature for this
whole file is the file's absence at the base commit (pytest exit 4,
``ERROR: file or directory not found``), not an assertion failure; after the
implementation lands every check in this file must pass as written.

What is faked: the managed guest agent seam (a recording fake that can crash,
go unreachable or reboot), the operator-owned template manifest, and TIME (an
injected clock handed to ``statestore.Store(path, clock=...)`` through the
``statestore.store_for`` seam). No driver, no WinDivert, no guest, no host
mutation.
"""

from __future__ import annotations

from dataclasses import replace

from hyperv_mcp import leases, networkfault, policy, statestore
from hyperv_mcp.config import Config

VM = "e953c649-1234-5678-9abc-def012345678"
GUEST_1 = "aabbccdd-1234-4abc-8def-0123456789ab"
GUEST_2 = "22222222-2222-4222-8222-222222222222"
GUEST_3 = "33333333-3333-4333-8333-333333333333"
GUEST_4 = "44444444-4444-4444-8444-444444444444"
GUEST_5 = "55555555-5555-4555-8555-555555555555"
GUEST_A = GUEST_1
VM_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
OWNER = "agent-a"
OWNER_B = "agent-b"
OWNER_C = "agent-c"

PINNED_VERSION = "2.2.0"

TPL_SHARED = "loopback-tcp"
TPL_ISOLATED = "loopback-tcp-b"
TPL_REBOOT = "loopback-tcp-c"
TPL_BROAD = "broad-capture"
TPL_UNAPPROVED = "unapproved"


class _Clock:
    """Deterministic wall clock for ``statestore.Store(path, clock=...)``."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


def _cfg(tmp_path) -> Config:
    cfg = Config(
        allowed_vm_patterns=["*"],
        state_db_path=str(tmp_path / "state.db"),
    )
    cfg.destructive.network_fault = True
    return cfg


def _clock_store(monkeypatch, cfg: Config, clock: _Clock) -> statestore.Store:
    statestore.open(cfg.state_db_path).close()
    store = statestore.Store(cfg.state_db_path, clock=clock)
    monkeypatch.setattr(statestore, "store_for", lambda c, environ=None: store)
    return store


def _refusal(fn, *args, **kwargs) -> tuple[str, str]:
    """(exception class name, reason slug) of a refused network-fault call."""
    try:
        fn(*args, **kwargs)
    except networkfault.NetworkFaultError as exc:
        return type(exc).__name__, exc.reason
    raise AssertionError(
        "the call was NOT refused (expected a networkfault.NetworkFaultError)")


def _policy_denied(fn, *args, **kwargs) -> str:
    """The ``PolicyDenied`` category of a refused call."""
    try:
        fn(*args, **kwargs)
    except policy.PolicyDenied as exc:
        return exc.category
    raise AssertionError(
        "the call was NOT refused by policy (expected policy.PolicyDenied)")


class _FakeAgent:
    """The managed guest agent seam: attestation, filter apply/read/clear."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.deployments: list[str] = []
        self.attestation_payload = {
            "verified": True, "admin": True, "version": PINNED_VERSION}
        self.filters: dict = {}
        self.unreachable = False
        self.crash_on_apply = False

    def attestation(self):
        self.calls.append("attestation")
        if self.unreachable:
            raise RuntimeError("the guest agent is unreachable")
        return dict(self.attestation_payload)

    def apply_filter(self, *, template_id, generation, fixture_id):
        self.calls.append("apply_filter")
        self.deployments.append("apply_filter")
        if self.unreachable or self.crash_on_apply:
            raise RuntimeError("the guest agent lost the connection")
        self.filters[template_id] = {
            "installed": True, "generation": int(generation),
            "pass_through": False}
        return {"installed": True, "generation": int(generation),
                "pass_through": False}

    def read_filter(self, *, template_id, generation):
        self.calls.append("read_filter")
        if self.unreachable:
            raise RuntimeError("the guest agent is unreachable")
        entry = self.filters.get(template_id)
        if entry is None:
            return {"installed": False, "generation": None, "pass_through": True}
        return dict(entry)

    def pass_through(self):
        self.calls.append("pass_through")
        self.deployments.append("pass_through")
        for entry in self.filters.values():
            entry["pass_through"] = True

    def clear_filter(self, *, template_id, generation):
        self.calls.append("clear_filter")
        self.deployments.append("clear_filter")
        entry = self.filters.get(template_id)
        if entry is not None and int(entry["generation"]) != int(generation):
            raise networkfault.NetworkFaultConflict(
                "a newer filter is installed on that guest",
                reason="stale_generation")
        self.filters.pop(template_id, None)


def _templates():
    """The operator-owned divert template manifest."""
    return {
        TPL_SHARED: networkfault.WinDivertTemplate(
            template_id=TPL_SHARED, guest_id=GUEST_1,
            fixture_id="synthetic-vb", bounded=True, approved=True,
            shared_guest=True),
        TPL_ISOLATED: networkfault.WinDivertTemplate(
            template_id=TPL_ISOLATED, guest_id=GUEST_2,
            fixture_id="synthetic-vb", bounded=True, approved=True,
            shared_guest=False),
        TPL_REBOOT: networkfault.WinDivertTemplate(
            template_id=TPL_REBOOT, guest_id=GUEST_3,
            fixture_id="synthetic-vb", bounded=True, approved=True,
            shared_guest=False),
        TPL_BROAD: networkfault.WinDivertTemplate(
            template_id=TPL_BROAD, guest_id=GUEST_4,
            fixture_id="", bounded=False, approved=True, shared_guest=False),
        TPL_UNAPPROVED: networkfault.WinDivertTemplate(
            template_id=TPL_UNAPPROVED, guest_id=GUEST_5,
            fixture_id="", bounded=True, approved=False, shared_guest=False),
    }


def _service(cfg, agent, *, templates=None):
    backend = networkfault.WinDivertBackend(
        agent=agent,
        templates=templates if templates is not None else _templates(),
        required_version=PINNED_VERSION,
    )
    return networkfault.NetworkFaultService(cfg, backends={"windivert": backend})


def _request(template_id, *, owner=OWNER, acknowledge=False, extra=None,
             ttl_s=None, confirm=True, vm_key=None):
    desired = {"template_id": template_id}
    if extra:
        desired.update(extra)
    if vm_key is None:
        templates = _templates()
        vm_key = templates[template_id].guest_id if template_id in templates else VM
    return networkfault.FaultRequest(
        backend_id="windivert", vm_key=vm_key, owner=owner, confirm=confirm,
        acknowledge=acknowledge, ttl_s=ttl_s, desired=desired)


def test_windivert_refuses_without_verified_managed_guest_capability(
        tmp_path, monkeypatch):
    """AC13 — an unverified attestation, a non-elevated guest agent, an
    unpinned agent version and an unapproved template are all refused before
    any driver/filter deployment action.
    """
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    agent = _FakeAgent()
    service = _service(cfg, agent)

    # (1) the capability attestation is not verified.
    agent.attestation_payload = {
        "verified": False, "admin": True, "version": PINNED_VERSION}
    assert _refusal(service.apply, _request(TPL_SHARED)) == (
        "NetworkFaultDenied", "unsupported_capability")
    assert agent.deployments == [], (
        f"an unverified guest must not trigger a deployment, got "
        f"{agent.deployments}")

    # (2) the guest agent is not elevated.
    agent.attestation_payload = {
        "verified": True, "admin": False, "version": PINNED_VERSION}
    assert _refusal(service.apply, _request(TPL_SHARED)) == (
        "NetworkFaultDenied", "unsupported_capability")
    assert agent.deployments == [], (
        f"a non-elevated guest must not trigger a deployment, got "
        f"{agent.deployments}")

    # (3) the guest agent is not the pinned version.
    agent.attestation_payload = {
        "verified": True, "admin": True, "version": "1.0.0"}
    assert _refusal(service.apply, _request(TPL_SHARED)) == (
        "NetworkFaultDenied", "unsupported_capability")
    assert agent.deployments == [], (
        f"an unpinned agent version must not trigger a deployment, got "
        f"{agent.deployments}")

    # (4) the named template is not approved.
    agent.attestation_payload = {
        "verified": True, "admin": True, "version": PINNED_VERSION}
    assert _refusal(service.apply, _request(TPL_UNAPPROVED)) == (
        "NetworkFaultDenied", "not_allowlisted")
    assert agent.deployments == [], (
        f"an unapproved template must not trigger a deployment, got "
        f"{agent.deployments}")

    # (5) the positive control: a verified guest applies an approved
    #     template, so the refusals above are the capability rules and not a
    #     blanket refusal.
    profile = service.apply(_request(TPL_SHARED))
    assert profile.state == "applied", (
        f"a verified guest must land applied, got {profile.state!r}")
    assert "apply_filter" in agent.deployments, (
        f"the permitted apply must have deployed the filter, got "
        f"{agent.deployments}")


def test_windivert_rejects_unbounded_or_caller_supplied_filters(
        tmp_path, monkeypatch):
    """AC14 — a caller-supplied divert filter, a broad (unbounded) template
    and a template outside the allowlist are rejected BEFORE the guest agent
    is called at all.
    """
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    agent = _FakeAgent()
    service = _service(cfg, agent)

    # (1) a caller-supplied filter expression.
    assert _refusal(service.apply, _request(
        TPL_SHARED, extra={"filter": "tcp and ip.DstPort == 443"})) == (
        "NetworkFaultDenied", "not_allowlisted")
    assert agent.calls == [], (
        f"a caller-supplied filter must be rejected before the agent call, got "
        f"{agent.calls}")

    # (2) a broad capture template.
    assert _refusal(service.apply, _request(TPL_BROAD)) == (
        "NetworkFaultDenied", "unsupported_capability")
    assert agent.calls == [], (
        f"an unbounded template must be rejected before the agent call, got "
        f"{agent.calls}")

    # (3) a template that is not in the operator allowlist.
    assert _refusal(service.apply, _request("anything-goes")) == (
        "NetworkFaultDenied", "not_allowlisted")
    assert agent.calls == [], (
        f"an unallowlisted template must be rejected before the agent call, "
        f"got {agent.calls}")

    # (4) the positive control: the bounded, approved, named template is
    #     eligible.
    profile = service.apply(_request(TPL_SHARED))
    assert profile.state == "applied", (
        f"an eligible template must land applied, got {profile.state!r}")
    assert agent.calls, "the eligible apply must have called the agent"


def test_windivert_apply_is_fenced_and_readback_based(tmp_path, monkeypatch):
    """AC15 — the apply needs the network-fault policy category, the explicit
    confirmation and a network_fault lease, it persists the generation, and it
    returns the agent's readback of the effective template/pass-through state.
    """
    assert "network_fault" in leases.SCOPES, (
        f"the network-fault lease scope must be registered, got {leases.SCOPES}")

    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    agent = _FakeAgent()
    service = _service(cfg, agent)
    request = _request(TPL_SHARED)

    # (1) the destructive category and the explicit confirmation are required.
    cfg.destructive.network_fault = False
    assert _policy_denied(service.apply, request) == "destructive:network_fault"
    cfg.destructive.network_fault = True
    assert _policy_denied(service.apply, replace(request, confirm=False)) == (
        "confirm")
    assert agent.deployments == [], (
        f"a refused apply must not deploy a filter, got {agent.deployments}")

    profile = service.apply(request)
    assert profile.state == "applied", (
        f"the permitted apply must land applied, got {profile.state!r}")

    # (2) the generation is persisted and handed to the guest agent.
    assert profile.generation >= 1, (
        f"the profile must carry a generation, got {profile.generation}")
    assert agent.filters[TPL_SHARED]["generation"] == profile.generation, (
        f"the guest agent must be told the persisted generation, got "
        f"{agent.filters[TPL_SHARED]}")

    # (3) the effective template/pass-through state comes from the agent's
    #     readback.
    effective = profile.effective
    assert effective["template_id"] == TPL_SHARED, (
        f"the readback must name the effective template, got {effective}")
    assert effective["pass_through"] is False, (
        f"the readback must report the pass-through state, got {effective}")
    assert effective["state"] == "applied", (
        f"the readback must report the applied state, got {effective}")
    refreshed = service.reconcile_profile(backend_id="windivert",
                                           path_key=profile.path_key)
    assert refreshed is not None and refreshed.state == "applied", (
        f"the reconciled profile must stay applied, got {refreshed}")

    # (4) a network_fault lease on the path blocks a foreign mutation.
    held = leases.acquire(cfg, profile.path_key, ["network_fault"], OWNER_C)
    try:
        assert _refusal(service.apply, _request(TPL_SHARED, owner=OWNER)) == (
            "NetworkFaultConflict", "conflict")
    finally:
        leases.release(cfg, held[0].lease_id, OWNER_C)


def test_windivert_rejects_vm_hint_for_a_different_attested_guest(
        tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    store = _clock_store(monkeypatch, cfg, _Clock())
    service = _service(cfg, _FakeAgent())

    assert _refusal(service.apply, _request(TPL_SHARED, vm_key=VM_B)) == (
        "NetworkFaultInvalid", "invalid_target")
    assert store.profile_list(backend_id="windivert") == []


def test_windivert_canonicalizes_matching_vm_hint(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    store = _clock_store(monkeypatch, cfg, _Clock())
    service = _service(cfg, _FakeAgent())

    profile = service.apply(_request(TPL_SHARED, vm_key=f"  {GUEST_A.upper()}  "))

    assert profile.state == "applied"
    assert profile.vm_key == GUEST_A
    row = store.profile_by_path("windivert", f"windivert:guest:{GUEST_A}")
    assert row is not None and row["vm_key"] == GUEST_A
    assert row["vm_key"] == profile.vm_key == GUEST_A


def test_windivert_accepts_empty_vm_hint(tmp_path, monkeypatch):
    cfg = _cfg(tmp_path)
    store = _clock_store(monkeypatch, cfg, _Clock())
    service = _service(cfg, _FakeAgent())

    profile = service.apply(_request(TPL_SHARED, vm_key=""))

    assert profile.state == "applied"
    assert profile.vm_key == ""
    row = store.profile_by_path("windivert", f"windivert:guest:{GUEST_A}")
    assert row is not None and row["vm_key"] == ""


def test_windivert_shared_guest_requires_acknowledgement_and_isolated_guests_can_differ(
        tmp_path, monkeypatch):
    """AC16 — a shared guest carries ONE acknowledged profile with serialized
    mutation; separate guests carry different simultaneous profiles.
    """
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    agent = _FakeAgent()
    service = _service(cfg, agent)

    # (1) the shared guest: agent A holds the profile.
    first = service.apply(_request(TPL_SHARED, owner=OWNER))

    # (2) a second agent mutating the SAME guest without acknowledging the
    #     active profile is refused and never deploys a filter.
    deployments_before = len(agent.deployments)
    assert _refusal(service.apply, _request(TPL_SHARED, owner=OWNER_B)) == (
        "NetworkFaultConflict", "conflict")
    assert len(agent.deployments) == deployments_before, (
        f"a refused shared-guest mutation must not deploy a filter, got "
        f"{agent.deployments[deployments_before:]}")
    shared_before_takeover = service.status(backend_id="windivert", vm_key=GUEST_1)
    assert len(shared_before_takeover) == 1
    assert shared_before_takeover[0].owner == OWNER
    assert shared_before_takeover[0].state == "applied", (
        "the refused second apply must not take the shared guest over")

    # (3) the acknowledged second agent takes the shared guest over.
    taken = service.apply(_request(TPL_SHARED, owner=OWNER_B, acknowledge=True))
    assert taken.state == "applied", (
        f"the acknowledged apply must land applied, got {taken.state!r}")
    assert taken.acknowledged is True, (
        "the takeover profile must record the acknowledgement")
    assert taken.generation > first.generation, (
        f"the takeover generation must advance, got {taken.generation} after "
        f"{first.generation}")
    shared_rows = service.status(backend_id="windivert", vm_key=GUEST_1)
    assert len(shared_rows) == 1, (
        f"a shared guest must carry exactly one profile, got {shared_rows}")
    assert shared_rows[0].path_key == first.path_key
    assert shared_rows[0].owner == OWNER_B
    assert shared_rows[0].state == "applied"

    # (4) separate guests carry different simultaneous profiles.
    other = service.apply(_request(TPL_ISOLATED, owner=OWNER_B))
    isolated_rows = service.status(backend_id="windivert", vm_key=GUEST_2)
    assert len(isolated_rows) == 1, (
        f"an isolated guest must carry exactly one profile, got {isolated_rows}")
    assert isolated_rows[0].path_key == other.path_key
    assert isolated_rows[0].owner == OWNER_B
    assert isolated_rows[0].state == "applied"
    assert other.path_key != taken.path_key, (
        "two separate guests must be two distinct paths")
    assert other.state == "applied", (
        f"the isolated guest profile must land applied, got {other.state!r}")
    assert other.effective["template_id"] == TPL_ISOLATED, (
        f"the isolated guest must carry its own template, got {other.effective}")
    reboot_guest = service.apply(_request(TPL_REBOOT, owner=OWNER_C))
    reboot_rows = service.status(backend_id="windivert", vm_key=GUEST_3)
    assert len(reboot_rows) == 1, (
        f"a third isolated guest must carry exactly one profile, got {reboot_rows}")
    assert reboot_rows[0].path_key == reboot_guest.path_key
    assert reboot_rows[0].owner == OWNER_C
    assert reboot_rows[0].state == "applied"
    assert reboot_guest.path_key not in {taken.path_key, other.path_key}


def test_windivert_crash_reboot_and_unknown_state_fail_open_without_stale_clear(
        tmp_path, monkeypatch):
    """AC17 — a crash during apply is UNKNOWN, a rebooted guest is cleaned up
    from the readback, an agent that cannot report is UNKNOWN (never a blind
    clear), and a newer generation is preserved.
    """
    cfg = _cfg(tmp_path)
    clock = _Clock()
    _clock_store(monkeypatch, cfg, clock)
    agent = _FakeAgent()
    service = _service(cfg, agent)

    # (1) the guest agent crashes during the apply: the profile is UNKNOWN,
    #     never reported applied.
    agent.crash_on_apply = True
    crashed = service.apply(_request(TPL_ISOLATED, owner=OWNER, ttl_s=100))
    assert crashed.state == "unknown", (
        f"a crashed guest apply must be reported unknown, got "
        f"{crashed.state!r}")
    assert crashed.effective.get("state") == "unknown", (
        f"the effective state must be reported unknown, got "
        f"{crashed.effective}")
    agent.crash_on_apply = False

    # (2) the guest reboots: the filter is gone, so the watchdog clears the
    #     profile from the readback without removing anything blindly.
    rebooted = service.apply(_request(TPL_REBOOT, owner=OWNER, ttl_s=100))
    assert rebooted.state == "applied", (
        f"the pre-reboot apply must land applied, got {rebooted.state!r}")
    agent.filters.clear()
    clock.advance(150.0)
    service.expire()
    after_reboot = [p for p in service.status(backend_id="windivert", vm_key=GUEST_3)
                    if p.path_key == rebooted.path_key][0]
    assert after_reboot.state == "cleared", (
        f"a rebooted guest must be cleared from the readback, got "
        f"{after_reboot.state!r}")
    assert "clear_filter" not in agent.deployments, (
        f"a rebooted guest must not be blindly cleared, got "
        f"{agent.deployments}")

    # (3) the agent cannot report its state: UNKNOWN, and no blind clear.
    agent.unreachable = True
    unknown = service.reconcile_profile(backend_id="windivert",
                                         path_key=rebooted.path_key)
    assert unknown is not None and unknown.state == "unknown", (
        f"an agent that cannot report must be reported unknown, got {unknown}")
    assert unknown.effective.get("state") == "unknown", (
        f"the effective state must be reported unknown, got {unknown.effective}")
    assert "clear_filter" not in agent.deployments, (
        f"an unknown guest state must not trigger a blind clear, got "
        f"{agent.deployments}")
    agent.unreachable = False

    # (4) a newer generation is preserved: the previous owner cannot clear it.
    first = service.apply(_request(TPL_SHARED, owner=OWNER, ttl_s=100))
    clock.advance(150.0)
    taken = service.apply(_request(TPL_SHARED, owner=OWNER_B, acknowledge=True,
                                   ttl_s=300))
    assert taken.generation > first.generation, (
        f"the takeover generation must advance, got {taken.generation} after "
        f"{first.generation}")
    assert _refusal(service.clear, backend_id="windivert", path_key=taken.path_key,
                    owner=OWNER, generation=first.generation, confirm=True) == (
        "NetworkFaultConflict", "not_owner")
    live = [p for p in service.status(backend_id="windivert", vm_key=GUEST_1)
            if p.path_key == taken.path_key][0]
    assert live.state == "applied", (
        f"the newer generation must stay applied, got {live.state!r}")
    assert agent.filters[TPL_SHARED]["generation"] == taken.generation, (
        f"the guest must still carry the newer generation, got "
        f"{agent.filters[TPL_SHARED]}")
