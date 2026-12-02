"""Issue #102 acceptance check (AC18) — the ``network_fault`` lease scope is
exclusive with the ``lifecycle`` scope.

AC18 (01-issue-summary.md):
  WHEN a live ``lifecycle``-scoped lease is held on the VM that owns the
  requested network-fault path, THE SYSTEM SHALL refuse the apply before any
  host mutation, with reason ``conflict``; and a ``network_fault`` lease on
  that path SHALL NOT be granted while the lifecycle lease is held.

RED at base, GREEN after the implementation lands. The RED signature for this
file is the file's absence at the base commit (pytest exit 4,
``ERROR: file or directory not found``), not an assertion failure; after the
implementation lands the check must pass as written.

What is faked: the destructive-policy switch (a plain dataclass field), the
backend seam (a recording fake, the house idiom of
``tests/unit/test_h01_network_fault_profile.py``) and TIME (an injected clock
handed to ``statestore.Store(path, clock=...)`` through the
``statestore.store_for`` seam, the repo's established injectable clock). The
lease machinery is the repo's OWN: ``hyperv_mcp.leases.acquire`` /
``leases.release`` against the same durable state store the service uses. No
time.sleep, no PowerShell, no network, no Hyper-V host.
"""

from __future__ import annotations

import dataclasses

from hyperv_mcp import leases, networkfault, statestore
from hyperv_mcp.config import Config, DestructivePolicy

VM = "e953c649-1234-5678-9abc-def012345678"
OWNER = "agent-a"

#: The lifecycle lease is held by ANOTHER agent. The repo's lease model never
#: lets an agent block ITSELF (``leases.conflicts`` arm 3 and the owner filter
#: in ``statestore.lease_candidates_by_vm``), so a lifecycle lease held by the
#: same identity as the request would make every leg below vacuous.
LIFECYCLE_HOLDER = "agent-lifecycle"

#: The path key of the fake backend's single path. It CARRIES the owning VM's
#: key, which is the shape the frozen contract mandates for a VM-scoped path
#: (a path key "for a VM-scoped path embeds the VM key"), and it is what lets
#: the lease layer relate the path to the VM whose lifecycle lease blocks it.
PATH_KEY = f"fake:vm:{VM}:path-1"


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


def _refusal(fn, *args, **kwargs) -> tuple[str, str]:
    """(exception class name, reason slug) of a refused network-fault call.

    The manual form (rather than ``pytest.raises``) puts the AC label on the
    DID-NOT-RAISE path, so a missing refusal reads as this check's own
    failure instead of an anonymous error.
    """
    try:
        fn(*args, **kwargs)
    except networkfault.NetworkFaultError as exc:
        return type(exc).__name__, exc.reason
    raise AssertionError(
        "the call was NOT refused (expected a networkfault.NetworkFaultError)")


def _applied(service, request):
    """The apply that must SUCCEED.

    A blanket refusal must read as this check's own failure, not as an
    anonymous exception escaping the positive-control leg.
    """
    try:
        return service.apply(request)
    except Exception as exc:  # noqa: BLE001 - the point is to attribute it
        raise AssertionError(
            f"the apply must be permitted when no lifecycle lease is held, "
            f"but it raised {type(exc).__name__}: {exc}") from None


class _FakeBackend:
    """A minimal backend: it records the calls the lifecycle made."""

    backend_id = "fake"

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.effective: dict = {"state": "cleared"}

    def validate(self, desired, *, request):
        self.calls.append("validate")
        return networkfault.ValidatedProfile(
            desired=dict(desired), path_key=PATH_KEY, shared=False)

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


def test_network_fault_refuses_while_a_lifecycle_lease_is_held(
        tmp_path, monkeypatch):
    """AC18 — a live ``lifecycle`` lease on the VM that owns the requested
    network-fault path refuses the apply with reason ``conflict`` BEFORE the
    backend is touched and before a durable profile row is written, and a
    ``network_fault`` lease on that path is not granted while the lifecycle
    lease is held.
    """
    assert "network_fault" in leases.SCOPES, (
        f"the network-fault lease scope must be registered, got {leases.SCOPES}")
    assert "network_fault" in {
        f.name for f in dataclasses.fields(DestructivePolicy)
    }, "DestructivePolicy must declare the network_fault destructive category"

    cfg = _cfg(tmp_path)
    _clock_store(monkeypatch, cfg, _Clock())
    backend = _FakeBackend()
    service = networkfault.NetworkFaultService(cfg, backends={"fake": backend})
    request = networkfault.FaultRequest(
        backend_id="fake", vm_key=VM, owner=OWNER,
        desired={"value": 1}, confirm=True)

    # (1) another agent holds a live lifecycle lease on the VM that owns the
    #     path the request names.
    held = leases.acquire(cfg, VM, ["lifecycle"], LIFECYCLE_HOLDER)
    assert [lease.scope for lease in held] == ["lifecycle"], (
        f"the lifecycle lease must have been granted, got {held}")

    # (2) the apply is refused with reason "conflict", and the refusal happens
    #     BEFORE the backend is consulted: no backend call, no durable row.
    assert _refusal(service.apply, request) == (
        "NetworkFaultConflict", "conflict"), (
        "the apply must be refused with reason 'conflict' while a lifecycle "
        "lease is held on the VM that owns the path")
    assert backend.calls == [], (
        f"the refusal must happen before any backend call, got {backend.calls}")
    assert service.status(backend_id="fake") == [], (
        "the refused apply must not write a durable profile row")

    # (3) the converse leg: a network_fault lease on that path is NOT granted
    #     while the lifecycle lease is held.
    try:
        leases.acquire(cfg, PATH_KEY, ["network_fault"], OWNER)
    except leases.LeaseConflict:
        pass
    else:
        raise AssertionError(
            "a network_fault lease on the path was granted while a lifecycle "
            "lease was held on the VM that owns the path")

    # (4) and it IS granted once the lifecycle lease is released, so the
    #     refusal above is the lifecycle exclusion and not a blanket refusal
    #     of the network_fault scope.
    leases.release(cfg, held[0].lease_id, LIFECYCLE_HOLDER)
    granted = leases.acquire(cfg, PATH_KEY, ["network_fault"], OWNER)
    try:
        assert [lease.scope for lease in granted] == ["network_fault"], (
            f"the network_fault lease must be granted once the lifecycle "
            f"lease is released, got {granted}")
    finally:
        leases.release(cfg, granted[0].lease_id, OWNER)

    # (5) the positive control: with no lifecycle lease held the very same
    #     apply succeeds and lands applied, which is what makes the refusal in
    #     (2) the lifecycle exclusion and not a blanket refusal.
    profile = _applied(service, request)
    assert profile.state == "applied", (
        f"a permitted apply must land applied, got {profile.state!r}")
    assert profile.path_key == PATH_KEY, (
        f"the profile must carry the path key the check reasons about, got "
        f"{profile.path_key!r}")
    assert backend.calls, (
        "the permitted apply must have reached the backend")
