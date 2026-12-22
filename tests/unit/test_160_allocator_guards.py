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


def test_barrier_holds_lock_across_registration(tmp_path):
    # FB-002: the barrier holds the admission lock across the yielded body, so a
    # regrant on another thread cannot advance the generation before the effect
    # registers. On a lock-released-at-yield mutant, registration raises
    # StaleGeneration and out["reg"] != "ok".
    import threading

    s = _store(tmp_path)
    a = s.acquire("vm-a", owner="a", quota=1, ttl_s=300)
    in_body = threading.Event()
    out: dict = {}

    def body():
        with s.barrier(a.alloc_id, a.generation) as bar:
            in_body.set()
            try:
                bar.register_in_flight("w")
                out["reg"] = "ok"
            except Exception as exc:  # noqa: BLE001
                out["reg"] = type(exc).__name__

    t = threading.Thread(target=body)
    t.start()
    assert in_body.wait(timeout=5)
    # Regrant here blocks until the barrier body releases the lock (HEAD holds it).
    s.regrant(a.alloc_id)
    t.join(timeout=5)
    assert out["reg"] == "ok"


def test_cross_process_exclusivity(tmp_path):
    # FB-014: two independent processes claiming the same vm_key produce exactly
    # one winner; BEGIN IMMEDIATE serializes the check-and-insert across processes.
    import subprocess
    import sys
    from pathlib import Path

    db = tmp_path / "alloc.db"
    gate = tmp_path / "gate"
    src = str(Path(__file__).resolve().parents[2] / "src")
    template = (
        "import os, sys, time\n"
        f"sys.path.insert(0, {src!r})\n"
        "from hyperv_mcp.allocator import AllocatorStore, AllocatorError\n"
        f"s = AllocatorStore({str(db)!r})\n"
        f"while not os.path.exists({str(gate)!r}): time.sleep(0.005)\n"
        "try:\n"
        "    s.acquire('vm-a', owner=OWNER, quota=1, ttl_s=300)\n"
        "    print('OK')\n"
        "except AllocatorError:\n"
        "    print('REFUSED')\n"
    )
    procs = []
    for owner in ("a", "b"):
        script = tmp_path / f"child_{owner}.py"
        script.write_text(template.replace("OWNER", repr(owner)), encoding="utf-8")
        procs.append(subprocess.Popen(
            [sys.executable, str(script)], stdout=subprocess.PIPE, text=True))
    gate.write_text("go", encoding="utf-8")
    outs = [p.communicate(timeout=30)[0].strip() for p in procs]
    assert sorted(outs) == ["OK", "REFUSED"], outs
    from hyperv_mcp.allocator import AllocatorStore
    s = AllocatorStore(str(db))
    active = s._conn.execute(
        "SELECT alloc_id FROM vm_allocations WHERE state='active'").fetchall()
    assert len(active) == 1
