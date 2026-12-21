"""Guard tests for the #160 allocator round-2/3 fixes (FC-1, FC-2, FC-3, FC-7, FC-8).

Each case must FAIL if its fix is reverted. Not frozen; additive.
"""
from __future__ import annotations

import pytest

from hyperv_mcp.allocator import (
    AdmissionClosed,
    AllocatorError,
    AllocatorStore,
    get_store,
)


class Clock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, dt: float) -> None:
        self.t += dt


def _store(tmp_path, clock=None) -> AllocatorStore:
    return AllocatorStore(str(tmp_path / "alloc.db"), clock)


def test_foreign_owner_acquire_refused(tmp_path):
    s = _store(tmp_path)
    s.acquire("vm-a", owner="a", quota=1, ttl_s=300)
    with pytest.raises(AllocatorError):
        s.acquire("vm-a", owner="b", quota=1, ttl_s=300)


def test_quarantined_vm_blocks_other_owner(tmp_path):
    # FC-8: a quarantined allocation still holds the vm_key.
    s = _store(tmp_path)
    a = s.acquire("vm-a", owner="a", quota=1, ttl_s=300)
    s.mark_fixture(a.alloc_id, "f1")
    s.quarantine(a.alloc_id, "a", "unknown effect")
    with pytest.raises(AllocatorError):
        s.acquire("vm-a", owner="b", quota=1, ttl_s=300)


def test_lapsed_active_row_stops_blocking(tmp_path):
    # FC-8: a lapsed active row with no in-flight effects is expired in place.
    clock = Clock()
    s = _store(tmp_path, clock)
    a = s.acquire("vm-a", owner="a", quota=1, ttl_s=10)
    clock.advance(20)  # TTL lapses
    b = s.acquire("vm-a", owner="b", quota=1, ttl_s=300)  # must succeed
    assert b.alloc_id != a.alloc_id
    assert s.get(a.alloc_id)["state"] == "expired"


def test_admit_closed_after_release(tmp_path):
    s = _store(tmp_path)
    a = s.acquire("vm-a", owner="a", quota=1, ttl_s=300)
    s.release(a.alloc_id, owner="a")
    with pytest.raises(AdmissionClosed):
        s.admit(a.alloc_id, a.generation)


def test_regrant_refuses_quarantined(tmp_path):
    s = _store(tmp_path)
    a = s.acquire("vm-a", owner="a", quota=1, ttl_s=300)
    s.mark_fixture(a.alloc_id, "f1")
    s.quarantine(a.alloc_id, "a", "unknown effect")
    with pytest.raises(AllocatorError):
        s.regrant(a.alloc_id)


def test_complete_in_flight_then_handback(tmp_path):
    s = _store(tmp_path)
    a = s.acquire("vm-a", owner="a", quota=1, ttl_s=300)
    with s.barrier(a.alloc_id, a.generation) as bar:
        bar.register_in_flight("effect-1")
    assert s.handback(a.alloc_id) is False
    s.complete_in_flight(a.alloc_id, a.generation, "effect-1")
    assert s.handback(a.alloc_id) is True


def test_renew_refuses_released(tmp_path):
    s = _store(tmp_path)
    a = s.acquire("vm-a", owner="a", quota=1, ttl_s=300)
    s.release(a.alloc_id, owner="a")
    with pytest.raises(AllocatorError):
        s.renew(a.alloc_id, owner="a")


def test_get_store_singleton(tmp_path):
    p = str(tmp_path / "alloc.db")
    assert get_store(p) is get_store(p)
