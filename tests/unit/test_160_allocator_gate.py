"""Frozen acceptance checks for issue #160 (trace 160-warm-vm-allocator).

RED at base origin/main@615f2ae5d (the allocator/grader/measurement layer does
not exist yet: imports fail, tools absent). GREEN at the fix head.

Each check is DISCRIMINATING unless marked PRESERVING/NEW-SURFACE. They target
the intended public surface:
  - hyperv_mcp.allocator  (Allocation, AllocatorStore, admission barrier, revoke, handback)
  - hyperv_mcp.grader     (case/label/witness/ledger model, grade -> pass/fail/abstain)
  - hyperv_mcp.measurement(journey/offer IDs, terminal outcome, deadline charging, p95, bootstrap)
  - server.py MCP tools   hyperv_alloc_acquire/renew/reattach/release/quarantine
"""
from __future__ import annotations

import pytest

# Top-level imports so the module is RED/ERROR at base (the layer is absent) and
# collects cleanly at the fix head. Matches the #188 red-checkpoint precedent.
from hyperv_mcp import allocator as _alloc_mod  # noqa: E402
from hyperv_mcp import controller_probe as _cp_mod  # noqa: E402
from hyperv_mcp import grader as _grader_mod  # noqa: E402
from hyperv_mcp import measurement as _meas_mod  # noqa: E402


def _allocator():
    return _alloc_mod


# --- AC-1: allocator lifecycle persists quota/owner/generation/identity/in-flight ---
def test_c1_acquire_persists_allocation_with_owner_generation_and_quota(tmp_path):
    alloc = _allocator()
    store = alloc.AllocatorStore(tmp_path / "state.db")
    a = store.acquire(vm_key="vm-a", owner="agent-a", quota=2, ttl_s=300)
    assert a.owner == "agent-a"
    assert a.generation >= 1
    assert a.quota == 2
    assert a.state == "active"
    row = store.get(a.alloc_id)
    assert row is not None and row["owner"] == "agent-a" and row["generation"] == a.generation


def test_c1b_renew_reattach_expire_release_quarantine_lifecycle(tmp_path):
    alloc = _allocator()
    store = alloc.AllocatorStore(tmp_path / "state.db")
    a = store.acquire(vm_key="vm-a", owner="agent-a", quota=1, ttl_s=1)
    store.renew(a.alloc_id, "agent-a")
    b = store.reattach(a.alloc_id, "agent-a")
    assert b.alloc_id == a.alloc_id
    store.release(a.alloc_id, "agent-a")
    assert store.get(a.alloc_id)["state"] == "released"
    c = store.acquire(vm_key="vm-a", owner="agent-a", quota=1, ttl_s=300)
    store.quarantine(c.alloc_id, "agent-a", reason="unknown-effect")
    assert store.get(c.alloc_id)["state"] == "quarantined"


# --- AC-2: per-allocation admission barrier binds generation, atomic vs drain/regrant ---
def test_c2_barrier_binds_generation_and_blocks_stale_regrant(tmp_path):
    alloc = _allocator()
    store = alloc.AllocatorStore(tmp_path / "state.db")
    a = store.acquire(vm_key="vm-a", owner="agent-a", quota=1, ttl_s=300)
    # A barrier admitted at generation G registers the in-flight effect.
    with store.barrier(a.alloc_id, a.generation) as bar:
        assert bar.generation == a.generation
        bar.register_in_flight("effect-1")
    # Regrant bumps generation; a barrier bound to the OLD generation must not pass.
    store.regrant(a.alloc_id)
    assert store.get(a.alloc_id)["generation"] > a.generation
    with pytest.raises(alloc.StaleGeneration):
        with store.barrier(a.alloc_id, a.generation):
            pass


# --- AC-3: revocation closes admission, cancels stale, quarantines unknown effects ---
def test_c3_revoke_closes_admission_and_quarantines_unknown_effect(tmp_path):
    alloc = _allocator()
    store = alloc.AllocatorStore(tmp_path / "state.db")
    a = store.acquire(vm_key="vm-a", owner="agent-a", quota=1, ttl_s=300)
    store.revoke(a.alloc_id)
    assert store.get(a.alloc_id)["state"] in ("quarantined", "revoked")
    # After revoke, a new barrier on the old generation is refused.
    with pytest.raises(alloc.AdmissionClosed):
        with store.barrier(a.alloc_id, a.generation):
            pass


# --- AC-4: writer paused across expiry+regrant finishes-before-handoff or never took effect ---
def test_c4_paused_writer_either_finished_or_never_effective(tmp_path):
    alloc = _allocator()
    store = alloc.AllocatorStore(tmp_path / "state.db")
    a = store.acquire(vm_key="vm-a", owner="agent-a", quota=1, ttl_s=300)
    with store.barrier(a.alloc_id, a.generation) as bar:
        bar.register_in_flight("w")
        bar.pause()  # simulate writer parked across expiry
        store.expire(a.alloc_id)
        store.regrant(a.alloc_id)
        outcome = bar.resume_or_refuse()
    assert outcome in ("finished", "never_effective")


# --- AC-6: generation check at capture/artifact publication ---
def test_c6_publication_rejects_stale_generation(tmp_path):
    alloc = _allocator()
    store = alloc.AllocatorStore(tmp_path / "state.db")
    a = store.acquire(vm_key="vm-a", owner="agent-a", quota=1, ttl_s=300)
    store.regrant(a.alloc_id)
    cur = store.get(a.alloc_id)["generation"]
    assert store.publish_artifact_ok(a.alloc_id, cur - 1) is False
    assert store.publish_artifact_ok(a.alloc_id, cur) is True


# --- AC-7: independent handback verifies stopped processes/cleared fixtures/baseline ---
def test_c7_handback_requires_clean_baseline(tmp_path):
    alloc = _allocator()
    store = alloc.AllocatorStore(tmp_path / "state.db")
    a = store.acquire(vm_key="vm-a", owner="agent-a", quota=1, ttl_s=300)
    store.mark_fixture(a.alloc_id, "f1")
    store.mark_owned_process(a.alloc_id, "p1")
    # Dirty handback refused.
    assert store.handback(a.alloc_id) is False
    store.clear_fixture(a.alloc_id, "f1")
    store.stop_owned_process(a.alloc_id, "p1")
    assert store.handback(a.alloc_id) is True
    assert store.get(a.alloc_id)["state"] == "released"


# --- AC-8: grader pass/fail/abstain + freeze-before-unblind + second verifier ---
def test_c8_grader_abstains_when_required_witness_missing():
    grader = _grader_mod
    case = grader.Case(case_id="c1", label="pass", required_witnesses=["w1"])
    verdict = grader.grade(case, observed_witnesses=[], durable_result=None, sibling_intact=True)
    assert verdict == "abstain"


def test_c8b_grader_pass_requires_durable_result_and_intact_sibling():
    grader = _grader_mod
    case = grader.Case(case_id="c2", label="pass", required_witnesses=["w1"])
    assert grader.grade(case, observed_witnesses=["w1"], durable_result="ok", sibling_intact=True) == "pass"
    assert grader.grade(case, observed_witnesses=["w1"], durable_result="ok", sibling_intact=False) == "fail"


def test_c8c_freeze_before_unblind_ordering():
    grader = _grader_mod
    led = grader.Ledger("live")
    with pytest.raises(grader.NotFrozen):
        led.unblind()
    led.freeze()
    led.unblind()  # ok after freeze


def test_c8d_second_verifier_rejects_altered_bundle():
    grader = _grader_mod
    bundle = grader.GraderBundle(records=[{"id": "r1", "label": "pass"}])
    assert grader.verify_bundle(bundle) is True
    bundle.records[0]["label"] = "fail"
    assert grader.verify_bundle(bundle) is False


# --- AC-9: measurement nearest-rank p95, deadline charging, bootstrap promotion ---
def test_c9_nearest_rank_p95_matches_formula():
    m = _meas_mod
    samples = list(range(1, 101))  # n=100
    # nearest-rank p95 at rank ceil(0.95*100)=95 -> 95th smallest = 95
    assert m.nearest_rank_p95(samples) == 95


def test_c9b_deadline_charging_counts_unsuccessful_offers():
    m = _meas_mod
    offers = [
        m.Offer(outcome="correct", latency_s=1.0),
        m.Offer(outcome="refused", latency_s=None),
        m.Offer(outcome="timeout", latency_s=None),
    ]
    dist = m.all_offer_latency(offers, deadline_s=30.0)
    # refused/timeout charged the full deadline.
    assert dist.count(30.0) == 2


def test_c9c_bootstrap_promotion_gate():
    m = _meas_mod
    # shared throughput 0.96 >= 0.95, p95 ratio 1.1 <= 1.20, vm-min ratio 0.7 <= 0.75 -> promote
    assert m.promote(shared_throughput=0.96, p95_ratio=1.10, vm_minutes_ratio=0.70) is True
    assert m.promote(shared_throughput=0.94, p95_ratio=1.10, vm_minutes_ratio=0.70) is False


# --- AC-10: controller reporting probe kept as a regression test (NEW-SURFACE) ---
def test_c10_controller_probe_regression_exists():
    # The probe logic must be importable as a pytest-checked unit, not only CI.
    assert hasattr(_cp_mod, "run_controller_probe")
