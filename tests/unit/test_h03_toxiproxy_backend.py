"""Issue #104 acceptance checks — the allowlisted Toxiproxy TCP backend.

ACs carried (01-issue-summary.md):
  AC8  test_toxiproxy_rejects_unallowlisted_service_and_non_tcp_protocols
  AC9  test_toxiproxy_applies_allowlisted_tcp_tls_passthrough_with_readback
  AC10 test_toxiproxy_shared_listener_and_isolated_proxy_paths
  AC11 test_toxiproxy_recovery_preserves_newer_generation_and_unknown_state

Issue #104 AC5 is NON-EXECUTABLE(HOST_ONLY): it needs a disposable lab with a
real proxy and a synthetic VB/Electron fixture, so it is deliberately NOT a
check in this file.

RED at base, GREEN after the implementation lands. The RED signature for this
whole file is the file's absence at the base commit (pytest exit 4,
``ERROR: file or directory not found``), not an assertion failure; after the
implementation lands every check in this file must pass as written.

What is faked: the Toxiproxy control seam (a recording fake that can go
unreachable), the operator-owned service allowlist, and TIME (an injected
clock handed to ``statestore.Store(path, clock=...)`` through the
``statestore.store_for`` seam). No proxy, no network, no TLS, no Electron.
"""

from __future__ import annotations

from hyperv_mcp import networkfault, statestore
from hyperv_mcp.config import Config

VM = "e953c649-1234-5678-9abc-def012345678"
OWNER = "agent-a"
OWNER_B = "agent-b"

SHARED_SERVICE = "payments"
ISOLATED_SERVICE = "search"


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


class _FakeProxy:
    """The Toxiproxy control seam: apply/read/remove a toxic on a proxy."""

    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.proxies: dict = {}
        self.unreachable = False

    def apply_toxic(self, *, proxy_id, toxic, generation):
        self.calls.append(("apply_toxic", proxy_id, generation))
        if self.unreachable:
            raise RuntimeError("the toxiproxy control endpoint is unreachable")
        entry = self.proxies.setdefault(
            proxy_id, {"toxics": [], "generation": int(generation)})
        entry["toxics"].append(dict(toxic))
        entry["generation"] = int(generation)

    def read_proxy(self, *, proxy_id):
        self.calls.append(("read_proxy", proxy_id))
        if self.unreachable:
            raise RuntimeError("the toxiproxy control endpoint is unreachable")
        entry = self.proxies.get(proxy_id)
        return {"toxics": list(entry["toxics"])} if entry else {"toxics": []}

    def remove_toxic(self, *, proxy_id, toxic_name, generation):
        self.calls.append(("remove_toxic", proxy_id, toxic_name, generation))
        if self.unreachable:
            raise RuntimeError("the toxiproxy control endpoint is unreachable")
        entry = self.proxies.get(proxy_id)
        if entry is None:
            return
        if int(entry["generation"]) != int(generation):
            raise networkfault.NetworkFaultConflict(
                "a newer toxic is installed on that proxy",
                reason="stale_generation")
        entry["toxics"] = [t for t in entry["toxics"]
                           if str(t.get("type")) != toxic_name]


def _services():
    """The operator-owned service allowlist."""
    return {
        SHARED_SERVICE: networkfault.ToxiproxyService(
            service_id=SHARED_SERVICE,
            proxy_id="proxy-payments",
            listener="0.0.0.0:8474",
            upstream="10.0.0.9:5432",
            protocol="tcp",
            tls_passthrough=True,
            supported_toxics=("latency", "timeout"),
            shared_listener=True,
        ),
        ISOLATED_SERVICE: networkfault.ToxiproxyService(
            service_id=ISOLATED_SERVICE,
            proxy_id="proxy-search",
            listener="127.0.0.1:15432",
            upstream="10.0.0.8:9200",
            protocol="tcp",
            tls_passthrough=False,
            supported_toxics=("latency", "timeout"),
            shared_listener=False,
        ),
    }


def _service(cfg, proxy, *, services=None):
    backend = networkfault.ToxiproxyBackend(
        proxy=proxy, services=services if services is not None else _services())
    return networkfault.NetworkFaultService(cfg, backends={"toxiproxy": backend})


def _request(service_id, *, owner=OWNER, acknowledge=False, protocol=None,
             toxic=None, extra=None, ttl_s=None):
    desired = {
        "service_id": service_id,
        "toxic": toxic if toxic is not None else {
            "type": "latency", "attributes": {"latency": 150, "jitter": 10}},
    }
    if protocol is not None:
        desired["protocol"] = protocol
    if extra:
        desired.update(extra)
    return networkfault.FaultRequest(
        backend_id="toxiproxy", vm_key=VM, owner=owner, confirm=True,
        acknowledge=acknowledge, ttl_s=ttl_s, desired=desired)


def test_toxiproxy_rejects_unallowlisted_service_and_non_tcp_protocols(
        tmp_path, monkeypatch):
    """AC8 — an unallowlisted service, a non-TCP protocol, a toxic outside
    the service's capability manifest and a caller-supplied upstream are all
    rejected WITHOUT creating or modifying a proxy.
    """
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    proxy = _FakeProxy()
    service = _service(cfg, proxy)

    # (1) a service that is absent from the allowlist.
    assert _refusal(service.apply, _request("postgres")) == (
        "NetworkFaultDenied", "not_allowlisted")
    assert proxy.calls == [], (
        f"an unallowlisted service must not touch a proxy, got {proxy.calls}")
    assert proxy.proxies == {}, (
        f"an unallowlisted service must not create a proxy, got {proxy.proxies}")

    # (2) UDP.
    assert _refusal(service.apply, _request(SHARED_SERVICE, protocol="udp")) == (
        "NetworkFaultDenied", "unsupported_capability")
    assert proxy.calls == [], (
        f"a non-TCP protocol must not touch a proxy, got {proxy.calls}")

    # (3) QUIC.
    assert _refusal(service.apply, _request(SHARED_SERVICE, protocol="quic")) == (
        "NetworkFaultDenied", "unsupported_capability")
    assert proxy.calls == [], (
        f"a non-TCP protocol must not touch a proxy, got {proxy.calls}")

    # (4) a toxic the service's capability manifest does not declare.
    assert _refusal(service.apply, _request(
        SHARED_SERVICE, toxic={"type": "slicer", "attributes": {"size": 10}})) == (
        "NetworkFaultDenied", "unsupported_capability")
    assert proxy.calls == [], (
        f"an unsupported toxic must not touch a proxy, got {proxy.calls}")

    # (5) a caller-supplied upstream endpoint.
    assert _refusal(service.apply, _request(
        SHARED_SERVICE, extra={"upstream": "10.9.9.9:1234"})) == (
        "NetworkFaultDenied", "not_allowlisted")
    assert proxy.calls == [], (
        f"a caller-supplied upstream must not touch a proxy, got {proxy.calls}")

    # (6) the positive control: the allowlisted service applies, so the
    #     refusals above are the allowlist/capability rules and not a blanket
    #     refusal.
    profile = service.apply(_request(SHARED_SERVICE))
    assert profile.state == "applied", (
        f"the allowlisted service must land applied, got {profile.state!r}")
    assert proxy.calls, "the allowlisted apply must have reached the proxy"


def test_toxiproxy_applies_allowlisted_tcp_tls_passthrough_with_readback(
        tmp_path, monkeypatch):
    """AC9 — the fault is applied only through the service's CONFIGURED
    listener/proxy, the proxy and toxic readback is returned, and the result
    is described as TCP/TLS passthrough rather than HTTP inspection.
    """
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    proxy = _FakeProxy()
    service = _service(cfg, proxy)

    profile = service.apply(_request(SHARED_SERVICE))

    # Only the configured proxy was touched.
    touched = {c[1] for c in proxy.calls}
    assert touched == {"proxy-payments"}, (
        f"only the configured proxy may be touched, got {sorted(touched)}")

    effective = profile.effective
    assert effective["proxy_id"] == "proxy-payments", (
        f"the readback must name the configured proxy, got {effective}")
    assert effective["listener"] == "0.0.0.0:8474", (
        f"the readback must name the configured listener, got {effective}")
    assert effective["upstream"] == "10.0.0.9:5432", (
        f"the readback must name the configured upstream, got {effective}")
    assert effective["toxics"], f"the readback must carry the toxic, got {effective}"
    assert effective["toxics"][0]["type"] == "latency", (
        f"the readback must carry the applied toxic, got {effective}")

    # The result is a TCP/TLS passthrough, never an HTTP-level inspection
    # claim: the declared mode enum has no HTTP member.
    assert effective["protocol"] == "tcp", (
        f"the readback must describe the TCP protocol, got {effective}")
    assert effective["mode"] == "tls_passthrough", (
        f"the readback must describe TLS passthrough, got {effective}")
    assert effective["mode"] in networkfault.ToxiproxyBackend.MODES, (
        f"the mode must be a declared backend mode, got {effective['mode']!r}")
    assert not any("http" in mode for mode in networkfault.ToxiproxyBackend.MODES), (
        f"the backend must not declare an HTTP-inspection mode, got "
        f"{networkfault.ToxiproxyBackend.MODES}")

    # The readback survives a readback-first reconciliation.
    refreshed = service.reconcile_profile(backend_id="toxiproxy",
                                           path_key=profile.path_key)
    assert refreshed is not None and refreshed.state == "applied", (
        f"the reconciled profile must stay applied, got {refreshed}")
    assert refreshed.effective["toxics"][0]["type"] == "latency", (
        f"the reconciled readback must carry the toxic, got "
        f"{refreshed.effective}")


def test_toxiproxy_shared_listener_and_isolated_proxy_paths(tmp_path, monkeypatch):
    """AC10 — a shared listener carries ONE acknowledged profile with
    serialized mutation; unique preconfigured proxy identities carry distinct
    concurrent profiles.
    """
    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    proxy = _FakeProxy()
    service = _service(cfg, proxy)

    # (1) the shared listener: agent A holds the profile.
    first = service.apply(_request(SHARED_SERVICE, owner=OWNER))

    # (2) a second agent mutating the SAME shared listener without
    #     acknowledging the active profile is refused, and no toxic is ever
    #     written.
    writes_before = len([c for c in proxy.calls if c[0] == "apply_toxic"])
    assert _refusal(service.apply, _request(SHARED_SERVICE, owner=OWNER_B)) == (
        "NetworkFaultConflict", "conflict")
    assert len([c for c in proxy.calls if c[0] == "apply_toxic"]) == writes_before, (
        f"a refused shared-listener mutation must not write a toxic, got "
        f"{proxy.calls}")
    assert service.status(backend_id="toxiproxy", vm_key=VM)[0].owner == OWNER, (
        "the refused second apply must not take the shared listener over")

    # (3) the acknowledged second agent takes the shared listener over: one
    #     profile remains, with an advanced generation.
    taken = service.apply(_request(SHARED_SERVICE, owner=OWNER_B,
                                   acknowledge=True))
    assert taken.state == "applied", (
        f"the acknowledged apply must land applied, got {taken.state!r}")
    assert taken.acknowledged is True, (
        "the takeover profile must record the acknowledgement")
    assert taken.generation > first.generation, (
        f"the takeover generation must advance, got {taken.generation} after "
        f"{first.generation}")
    shared_rows = [p for p in service.status(backend_id="toxiproxy", vm_key=VM)
                   if p.path_key == first.path_key]
    assert len(shared_rows) == 1, (
        f"a shared listener must carry exactly one profile, got {shared_rows}")

    # (4) unique preconfigured proxy identities: distinct concurrent
    #     profiles, no conflict.
    iso = service.apply(_request(ISOLATED_SERVICE, owner=OWNER))
    assert iso.path_key != first.path_key, (
        "a unique proxy identity must be its own path")
    assert iso.state == "applied", (
        f"the isolated proxy profile must land applied, got {iso.state!r}")
    live = {p.path_key for p in service.status(backend_id="toxiproxy")}
    assert first.path_key in live and iso.path_key in live, (
        f"both profiles must be recorded, got {sorted(live)}")


def test_toxiproxy_recovery_preserves_newer_generation_and_unknown_state(
        tmp_path, monkeypatch):
    """AC11 — recovery fences by owner+generation, an unreadable proxy is
    reported UNKNOWN rather than cleared, and the recovery is readback-first.
    """
    cfg = _cfg(tmp_path)
    clock = _Clock()
    _clock_store(monkeypatch, cfg, clock)
    proxy = _FakeProxy()
    service = _service(cfg, proxy)

    first = service.apply(_request(SHARED_SERVICE, owner=OWNER, ttl_s=100))
    clock.advance(150.0)
    taken = service.apply(_request(SHARED_SERVICE, owner=OWNER_B,
                                   acknowledge=True, ttl_s=100))
    clock.advance(150.0)

    # (1) a stale cleanup leg must not remove the newer generation's toxic.
    #     BOTH generations are expired here, so only the owner+generation
    #     fence can stop the clear.
    touched = service.expire(snapshot=[first])
    assert touched == [], (
        f"a stale cleanup must not clear anything, got {touched}")
    live = service.status(backend_id="toxiproxy", vm_key=VM)[0]
    assert live.generation == taken.generation, (
        f"the live generation must be untouched, got {live.generation}")
    assert live.state == "applied", (
        f"the newer generation must stay applied, got {live.state!r}")
    assert proxy.proxies["proxy-payments"]["toxics"], (
        "the newer generation's toxic must survive the stale cleanup")

    # (2) a stale clear by the previous owner is fenced.
    assert _refusal(service.clear, backend_id="toxiproxy", path_key=live.path_key,
                    owner=OWNER, generation=first.generation, confirm=True) == (
        "NetworkFaultConflict", "not_owner")
    assert service.status(backend_id="toxiproxy", vm_key=VM)[0].state == "applied", (
        "a fenced clear must leave the newer generation applied")

    # (3) the same owner with a stale generation is fenced by the generation.
    iso = service.apply(_request(ISOLATED_SERVICE, owner=OWNER, ttl_s=100))
    iso2 = service.apply(_request(ISOLATED_SERVICE, owner=OWNER, ttl_s=300))
    assert iso2.generation > iso.generation
    assert _refusal(service.clear, backend_id="toxiproxy", path_key=iso2.path_key,
                    owner=OWNER, generation=iso.generation, confirm=True) == (
        "NetworkFaultConflict", "stale_generation")
    assert [p for p in service.status(backend_id="toxiproxy")
            if p.path_key == iso2.path_key][0].state == "applied", (
        "a generation-fenced clear must leave the newer generation applied")

    # (4) an unreadable proxy is UNKNOWN, never cleared, and the toxic is not
    #     blindly removed.
    proxy.unreachable = True
    unknown = service.reconcile_profile(backend_id="toxiproxy",
                                         path_key=taken.path_key)
    assert unknown is not None and unknown.state == "unknown", (
        f"an unreadable proxy must be reported unknown, got {unknown}")
    assert unknown.effective.get("state") == "unknown", (
        f"the effective state must be reported unknown, got {unknown.effective}")
    assert proxy.proxies["proxy-payments"]["toxics"], (
        "an unknown remote state must not be blindly cleared")

    # (5) once the proxy answers again the readback-first recovery restores
    #     the applied state.
    proxy.unreachable = False
    recovered = service.reconcile_profile(backend_id="toxiproxy",
                                          path_key=taken.path_key)
    assert recovered is not None and recovered.state == "applied", (
        f"the readback-first recovery must restore applied, got {recovered}")
    assert recovered.effective["toxics"][0]["type"] == "latency", (
        f"the recovered readback must carry the toxic, got {recovered.effective}")

    # (6) the durable owner/generation state survives a fresh service over the
    #     same store.
    reborn = _service(cfg, proxy)
    rows = reborn.status(backend_id="toxiproxy", vm_key=VM)
    by_path = {p.path_key: p for p in rows}
    assert taken.path_key in by_path, (
        f"the durable profile row must survive a service re-instantiation, "
        f"got {sorted(by_path)}")
    assert by_path[taken.path_key].generation == taken.generation, (
        f"the durable generation must survive, got "
        f"{by_path[taken.path_key].generation}")
    assert by_path[taken.path_key].owner == OWNER_B, (
        f"the durable owner must survive, got {by_path[taken.path_key].owner}")
