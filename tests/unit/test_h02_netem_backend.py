"""Issue #103 acceptance checks — the isolated Linux-router netem backend.

ACs carried (01-issue-summary.md):
  AC3  test_netem_rejects_unapproved_or_bypassable_topology
  AC4  test_netem_applies_and_reads_back_each_direction
  AC5  test_shared_router_path_serializes_profile_but_isolated_paths_do_not
  AC6  test_netem_watchdog_fences_generation_and_keeps_unknown
  AC7  test_netem_partial_apply_has_safe_clear_and_vm_remove_path

RED at base, GREEN after the implementation lands. The RED signature for this
whole file is the file's absence at the base commit (pytest exit 4,
``ERROR: file or directory not found``), not an assertion failure; after the
implementation lands every check in this file must pass as written.

What is faked: the router control seam (a recording fake that can fail one
direction or go unreachable), the topology manifest (operator-owned config),
and TIME (an injected clock handed to ``statestore.Store(path, clock=...)``
through the ``statestore.store_for`` seam). No real router, no network, no
SSH, no PowerShell.
"""

from __future__ import annotations

from hyperv_mcp import agent_isolation, leases, networkfault, statestore
from hyperv_mcp.config import Config

VM = "e953c649-1234-5678-9abc-def012345678"
VM_B = "22222222-3333-4444-5555-666666666666"
OWNER = "agent-a"
OWNER_B = "agent-b"

CLIENT_TO_SERVICE = "client_to_service"
SERVICE_TO_CLIENT = "service_to_client"


class _Clock:
    """Deterministic wall clock for ``statestore.Store(path, clock=...)``."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


def _cfg(tmp_path, *, network_fault: bool = True) -> Config:
    cfg = Config(
        allowed_vm_patterns=["*"],
        state_db_path=str(tmp_path / "state.db"),
    )
    cfg.destructive.network_fault = network_fault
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


class _FakeRouter:
    """The router control seam: qdisc writes, reads and deletes."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.qdiscs: dict = {}
        self.fail_direction = ""
        self.unreachable = False

    def write(self, *, path_id, direction, impairment, generation):
        self.calls.append(("write", path_id, direction, generation))
        if self.unreachable:
            raise RuntimeError("the router management channel is unreachable")
        if self.fail_direction and direction == self.fail_direction:
            raise RuntimeError(f"the qdisc write for {direction!r} failed")
        self.qdiscs[(path_id, direction)] = {
            "impairment": dict(impairment), "generation": int(generation)}

    def read(self, *, path_id, direction):
        self.calls.append(("read", path_id, direction))
        if self.unreachable:
            raise RuntimeError("the router management channel is unreachable")
        entry = self.qdiscs.get((path_id, direction))
        if entry is None:
            return {"active": False, "impairment": {}}
        return {"active": True, "impairment": dict(entry["impairment"]),
                "generation": entry["generation"]}

    def delete(self, *, path_id, direction, generation):
        self.calls.append(("delete", path_id, direction, generation))
        entry = self.qdiscs.get((path_id, direction))
        if entry is not None and int(entry["generation"]) != int(generation):
            raise networkfault.NetworkFaultConflict(
                "the live qdisc belongs to a newer generation",
                reason="stale_generation")
        self.qdiscs.pop((path_id, direction), None)


def _topologies():
    """The operator-owned topology manifests the backend validates against."""
    return {
        "router-a/ns-1": networkfault.RouterTopology(
            topology_id="router-a/ns-1",
            management_nic="eth-mgmt",
            data_interface="eth-data",
            egress_queues={CLIENT_TO_SERVICE: "root-1", SERVICE_TO_CLIENT: "root-2"},
            shared_path=False,
        ),
        "router-a/ns-2": networkfault.RouterTopology(
            topology_id="router-a/ns-2",
            management_nic="eth-mgmt",
            data_interface="eth-data",
            egress_queues={CLIENT_TO_SERVICE: "root-1", SERVICE_TO_CLIENT: "root-2"},
            shared_path=False,
        ),
        "router-a/shared": networkfault.RouterTopology(
            topology_id="router-a/shared",
            management_nic="eth-mgmt",
            data_interface="eth-data",
            egress_queues={CLIENT_TO_SERVICE: "root-1", SERVICE_TO_CLIENT: "root-2"},
            shared_path=True,
        ),
        # The management NIC and the shaped data interface are the same
        # link: shaping it could sever the recovery channel.
        "router-a/overlap": networkfault.RouterTopology(
            topology_id="router-a/overlap",
            management_nic="eth-data",
            data_interface="eth-data",
            egress_queues={CLIENT_TO_SERVICE: "root-1"},
            shared_path=False,
        ),
        # IPv6 is not covered on this routed path.
        "router-a/v4only": networkfault.RouterTopology(
            topology_id="router-a/v4only",
            management_nic="eth-mgmt",
            data_interface="eth-data",
            egress_queues={CLIENT_TO_SERVICE: "root-1", SERVICE_TO_CLIENT: "root-2"},
            ipv6_covered=False,
            shared_path=False,
        ),
    }


def _service(cfg, router, *, topologies=None):
    backend = networkfault.NetemBackend(
        router=router, topologies=topologies if topologies is not None else _topologies())
    return networkfault.NetworkFaultService(cfg, backends={"netem": backend})


def _request(topology_id, *, owner=OWNER, vm_key=VM, acknowledge=False,
             impairments=None, ttl_s=None):
    return networkfault.FaultRequest(
        backend_id="netem", vm_key=vm_key, owner=owner, confirm=True,
        acknowledge=acknowledge, ttl_s=ttl_s,
        desired={
            "topology_id": topology_id,
            "impairments": impairments if impairments is not None else {
                CLIENT_TO_SERVICE: {"delay": 120.0},
                SERVICE_TO_CLIENT: {"loss": 2.0},
            },
        })


def test_netem_rejects_unapproved_or_bypassable_topology(tmp_path, monkeypatch):
    """AC3 — an unregistered topology, a management/data path overlap, a
    missing dual-stack coverage and an unsupported impairment are all
    rejected BEFORE the router is contacted, with the reason named.
    """
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    router = _FakeRouter()
    service = _service(cfg, router)

    # (1) a topology that is not registered.
    assert _refusal(service.apply, _request("router-a/nowhere")) == (
        "NetworkFaultInvalid", "invalid_topology")
    assert router.calls == [], (
        f"an unregistered topology must be rejected before the router is "
        f"contacted, got {router.calls}")

    # (2) a topology whose management path overlaps the shaped data path.
    assert _refusal(service.apply, _request("router-a/overlap")) == (
        "NetworkFaultInvalid", "invalid_topology")
    assert router.calls == [], (
        f"an overlapping management/data path must be rejected before the "
        f"router is contacted, got {router.calls}")

    # (3) a topology that does not cover the requested address families.
    assert _refusal(service.apply, _request("router-a/v4only")) == (
        "NetworkFaultInvalid", "invalid_topology")
    assert router.calls == [], (
        f"a topology without dual-stack coverage must be rejected before the "
        f"router is contacted, got {router.calls}")

    # (4) an impairment outside the backend's declared capability.
    assert _refusal(service.apply, _request(
        "router-a/ns-1",
        impairments={CLIENT_TO_SERVICE: {"dns_delay": 120.0}})) == (
        "NetworkFaultDenied", "unsupported_capability")
    assert router.calls == [], (
        f"an unsupported impairment must be rejected before the router is "
        f"contacted, got {router.calls}")

    # (5) the positive control: an approved topology is applied, so the
    #     refusals above are the topology/capability rules and not a blanket
    #     refusal.
    profile = service.apply(_request("router-a/ns-1"))
    assert profile.state == "applied", (
        f"an approved topology must land applied, got {profile.state!r}")
    assert router.calls, "the approved apply must have reached the router"


def test_netem_applies_and_reads_back_each_direction(tmp_path, monkeypatch):
    """AC4 — each declared direction is applied EXPLICITLY (its own egress
    queue), the intended and effective state are both retained, and a profile
    the backend cannot represent is rejected.
    """
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    router = _FakeRouter()
    service = _service(cfg, router)

    profile = service.apply(_request("router-a/ns-1"))

    writes = [c for c in router.calls if c[0] == "write"]
    written = {c[2] for c in writes}
    assert written == {CLIENT_TO_SERVICE, SERVICE_TO_CLIENT}, (
        f"each declared direction must be applied explicitly, got {writes}")
    assert len(writes) == 2, (
        f"exactly one write per declared direction was expected, got {writes}")

    assert profile.state == "applied", (
        f"the profile must land applied, got {profile.state!r}")
    assert profile.desired[CLIENT_TO_SERVICE] == {"delay": 120.0}, (
        f"the intended state must be retained, got {profile.desired}")
    assert profile.desired[SERVICE_TO_CLIENT] == {"loss": 2.0}, (
        f"the intended state must be retained, got {profile.desired}")
    assert profile.effective[CLIENT_TO_SERVICE] == {"delay": 120.0}, (
        f"the effective readback must carry the client-to-service shaping, got "
        f"{profile.effective}")
    assert profile.effective[SERVICE_TO_CLIENT] == {"loss": 2.0}, (
        f"the effective readback must carry the service-to-client shaping, got "
        f"{profile.effective}")

    # A readback-first reconciliation reports the same effective state.
    refreshed = service.reconcile_profile(backend_id="netem",
                                           path_key=profile.path_key)
    assert refreshed is not None and refreshed.state == "applied", (
        f"the reconciled profile must stay applied, got {refreshed}")
    assert refreshed.effective[CLIENT_TO_SERVICE] == {"delay": 120.0}, (
        f"the reconciled effective state must be retained, got "
        f"{refreshed.effective}")

    # A profile the backend cannot represent is rejected.
    assert _refusal(service.apply, _request(
        "router-a/ns-1",
        impairments={SERVICE_TO_CLIENT: {"delay": 10.0},
                     "service_to_service": {"delay": 10.0}})) == (
        "NetworkFaultDenied", "unsupported_capability")


def test_shared_router_path_serializes_profile_but_isolated_paths_do_not(
        tmp_path, monkeypatch):
    """AC5 — a shared router path carries ONE acknowledged profile and a
    second mutation on it is refused; isolated router namespaces carry
    distinct concurrent profiles with no lease conflict.
    """
    assert "network_fault" in leases.SCOPES, (
        f"the network-fault lease scope must be registered, got {leases.SCOPES}")

    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    router = _FakeRouter()
    service = _service(cfg, router)

    # (1) the shared path: agent A holds the profile.
    first = service.apply(_request("router-a/shared", owner=OWNER))

    # (2) a second agent mutating the SAME shared path without acknowledging
    #     the active profile is refused.
    assert _refusal(service.apply, _request("router-a/shared", owner=OWNER_B)) == (
        "NetworkFaultConflict", "conflict")
    assert service.status(backend_id="netem", vm_key=VM)[0].owner == OWNER, (
        "the refused second apply must not take the shared path over")

    # (3) the acknowledged second agent DOES take the shared path over: one
    #     profile remains, its generation advanced, and it is acknowledged.
    taken = service.apply(_request("router-a/shared", owner=OWNER_B,
                                   acknowledge=True))
    assert taken.state == "applied", (
        f"the acknowledged apply must land applied, got {taken.state!r}")
    assert taken.acknowledged is True, (
        "the takeover profile must record the acknowledgement")
    assert taken.generation > first.generation, (
        f"the takeover generation must advance, got {taken.generation} after "
        f"{first.generation}")
    shared_rows = [p for p in service.status(backend_id="netem", vm_key=VM)
                   if p.path_key == first.path_key]
    assert len(shared_rows) == 1, (
        f"a shared path must carry exactly one profile, got {shared_rows}")

    # (4) the isolated paths: distinct concurrent profiles, no conflict.
    iso_a = service.apply(_request("router-a/ns-1", owner=OWNER))
    iso_b = service.apply(_request("router-a/ns-2", owner=OWNER_B))
    assert iso_a.path_key != iso_b.path_key, (
        "two isolated router namespaces must be two distinct paths")
    assert iso_a.state == "applied" and iso_b.state == "applied", (
        f"both isolated profiles must land applied, got {iso_a.state!r} and "
        f"{iso_b.state!r}")
    live = {p.path_key for p in service.status(backend_id="netem")}
    assert iso_a.path_key in live and iso_b.path_key in live, (
        f"both isolated profiles must be recorded, got {sorted(live)}")


def test_netem_watchdog_fences_generation_and_keeps_unknown(tmp_path, monkeypatch):
    """AC6 — a stale cleanup never removes a newer profile, and an
    unreachable router is reported UNKNOWN rather than cleared.
    """
    cfg = _cfg(tmp_path)
    clock = _Clock()
    _clock_store(monkeypatch, cfg, clock)
    router = _FakeRouter()
    service = _service(cfg, router)

    def _live(path_key):
        rows = [p for p in service.status(backend_id="netem")
                if p.path_key == path_key]
        assert len(rows) == 1, f"expected one profile on {path_key!r}, got {rows}"
        return rows[0]

    # (1) the shared path: agent A holds the profile, agent B takes it over
    #     with an explicit acknowledgement. BOTH generations are EXPIRED by
    #     the time the stale cleanup leg runs, so only the owner+generation
    #     fence can stop the clear.
    first = service.apply(_request("router-a/shared", owner=OWNER, ttl_s=100))
    clock.advance(150.0)
    taken = service.apply(_request("router-a/shared", owner=OWNER_B,
                                   acknowledge=True, ttl_s=100))
    clock.advance(150.0)

    touched = service.expire(snapshot=[first])
    assert touched == [], (
        f"a stale cleanup must not clear anything, got {touched}")
    live = _live(taken.path_key)
    assert live.generation == taken.generation, (
        f"the live profile generation must be untouched, got {live.generation}")
    assert live.state == "applied", (
        f"the newer profile must stay applied, got {live.state!r}")
    assert router.qdiscs, "the newer profile's qdisc must survive the stale cleanup"

    # (2) a stale clear by the PREVIOUS owner is fenced.
    assert _refusal(service.clear, backend_id="netem", path_key=live.path_key,
                    owner=OWNER, generation=first.generation, confirm=True) == (
        "NetworkFaultConflict", "not_owner")
    assert _live(taken.path_key).state == "applied", (
        "a fenced clear must leave the newer profile applied")

    # (3) the SAME owner with a stale generation is fenced by the generation.
    iso = service.apply(_request("router-a/ns-1", owner=OWNER, ttl_s=100))
    iso2 = service.apply(_request("router-a/ns-1", owner=OWNER, ttl_s=100))
    assert iso2.generation > iso.generation, (
        f"the generation must advance on a re-apply, got {iso2.generation} "
        f"after {iso.generation}")
    clock.advance(150.0)
    touched = service.expire(snapshot=[iso])
    assert touched == [], (
        f"a stale-generation cleanup must clear nothing, got {touched}")
    iso_live = _live(iso2.path_key)
    assert iso_live.generation == iso2.generation, (
        f"the live generation must be untouched, got {iso_live.generation}")
    assert iso_live.state == "applied", (
        f"the newer generation must stay applied, got {iso_live.state!r}")
    assert _refusal(service.clear, backend_id="netem", path_key=iso2.path_key,
                    owner=OWNER, generation=iso.generation, confirm=True) == (
        "NetworkFaultConflict", "stale_generation")
    assert _live(iso2.path_key).state == "applied", (
        "a generation-fenced clear must leave the newer generation applied")

    # (4) an unreachable router at expiry is UNKNOWN, never cleared.
    clock.advance(400.0)
    router.unreachable = True
    service.expire()
    unknown = _live(taken.path_key)
    assert unknown.state == "unknown", (
        f"an unreachable router must be reported unknown, got {unknown.state!r}")
    assert unknown.effective.get("state") == "unknown", (
        f"the effective state must be reported unknown, got {unknown.effective}")

    # (5) once the router answers again, the watchdog clears it.
    router.unreachable = False
    service.expire()
    cleared = _live(taken.path_key)
    assert cleared.state == "cleared", (
        f"a reachable router must be cleared by the watchdog, got "
        f"{cleared.state!r}")


def test_netem_partial_apply_has_safe_clear_and_vm_remove_path(tmp_path, monkeypatch):
    """AC7 — a partial apply is still clearable, the clear removes only the
    matching owned shaping, and the VM removal path is blocked while the
    state is UNKNOWN (with the recovery state retained).
    """
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    router = _FakeRouter()
    service = _service(cfg, router)

    # The second direction's qdisc write fails: a partial apply.
    router.fail_direction = SERVICE_TO_CLIENT
    partial = service.apply(_request("router-a/ns-1"))
    assert partial.state == "partial", (
        f"a half-applied profile must be reported partial, got "
        f"{partial.state!r}")
    assert CLIENT_TO_SERVICE in partial.effective, (
        f"the partial effective state must keep the applied direction, got "
        f"{partial.effective}")
    assert SERVICE_TO_CLIENT not in partial.effective, (
        f"the partial effective state must not claim the failed direction, "
        f"got {partial.effective}")

    # The emergency clear works after the failed apply, and it removes only
    # the shaping that is actually owned and applied.
    router.fail_direction = ""
    deletes_before = len([c for c in router.calls if c[0] == "delete"])
    cleared = service.clear(backend_id="netem", path_key=partial.path_key,
                             owner=OWNER, generation=partial.generation,
                             confirm=True)
    assert cleared.state == "cleared", (
        f"the emergency clear must land cleared, got {cleared.state!r}")
    deletes = [c for c in router.calls if c[0] == "delete"]
    assert len(deletes) == deletes_before + 1, (
        f"the clear must remove exactly the one applied shaping, got {deletes}")
    assert deletes[-1][2] == CLIENT_TO_SERVICE, (
        f"the clear must remove only the matching owned shaping, got {deletes}")
    assert not router.qdiscs, (
        f"no shaping may survive the clear, got {router.qdiscs}")

    # The clear is idempotent: a second clear does not touch the router.
    again = service.clear(backend_id="netem", path_key=partial.path_key,
                          owner=OWNER, generation=partial.generation,
                          confirm=True)
    assert again.state == "cleared", (
        f"a repeated clear must stay cleared, got {again.state!r}")
    assert len([c for c in router.calls if c[0] == "delete"]) == len(deletes), (
        "a repeated clear must not mutate the router again")

    # An unreachable router leaves the state UNKNOWN, and the VM removal path
    # is then refused while the recovery state is retained.
    router.unreachable = True
    unknown = service.reconcile_profile(backend_id="netem",
                                         path_key=partial.path_key)
    assert unknown is not None and unknown.state == "unknown", (
        f"an unreachable router must be reported unknown, got {unknown}")

    cfg.agent_isolation.cleanup_provider = "network_fault"
    agent_isolation.register_cleanup_provider("network_fault", service)
    refused = False
    try:
        agent_isolation.reconcile_before_remove(cfg, VM)
    except agent_isolation.CleanupRefusal:
        refused = True
    assert refused, (
        "the VM removal path must be refused while a profile may remain "
        "applied")
    retained = service.status(backend_id="netem", vm_key=VM)
    assert len(retained) == 1 and retained[0].state == "unknown", (
        f"the recovery state must be retained, got {retained}")
