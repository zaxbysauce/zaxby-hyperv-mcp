"""Issue #163 acceptance checks: start_run root-uniqueness under _RUNS_LOCK.

RED at base (f5b8e39), GREEN after the root-uniqueness fix (issue #163 AC1):
at base the stale-artifact probe runs BEFORE _RUNS_LOCK and the registry is
keyed on uuid4 run_id with no root-uniqueness check under the lock, so both
racers on one not-yet-existing run root are ADMITTED (two run_ids, one
root) - the #153 reuse guard cannot see it because a live run leaves no
manifest.json/evidence.mp4 behind. After the fix, admission is serialized
by _RUNS_LOCK and the second claimant on an already-claimed root is refused
invalid BEFORE any registry entry, directory creation, or journal write.

  AC1 test_concurrent_same_root_starts_admit_exactly_one (DISCRIMINATING)
      a barrier-aligned pair of start_run calls on one fresh run root must
      admit exactly one run; the loser is refused with error_class
      "invalid". The assertion is on the OUTCOME (exactly one admitted),
      which is deterministic under the fix (the lock serializes admission)
      and under the bug (both admitted -> the exactly-one assertion fails
      -> RED).
  AC1 test_sequential_second_start_on_claimed_root_refused (DISCRIMINATING)
      a second, sequential start_run on a root already claimed by a LIVE
      run must be refused invalid, create no second frames directory, and
      leave exactly one registry entry (the stronger same-class shape the
      issue probe observed at base).

Error-text contract with the fix: the refusal names the live run claiming
the root - the fix emits "already in use by run <id-prefix>"; the checks
assert the stable substring "already in use by run".

Plan-critic round-1 F-8 additions (three more DISCRIMINATING-shape checks
on the same admission seam):

  AC1 test_same_root_refused_while_first_initializing (DISCRIMINATING)
      a seeded registry entry in state "initializing" (the window between
      the registry insert and the directory creation) claims the root; a
      start_run on that same root must be refused invalid naming the live
      run, and the refusal must NOT remove the seeded claim. At base there
      is no root-uniqueness check under the lock, so the start is ADMITTED
      (ok=True) - RED.
  AC1 test_same_root_refused_while_first_closing (DISCRIMINATING)
      identical shape with the seeded claim in state "closing" (the window
      during stop_run's finalize). RED at base for the same reason.
  AC1 test_mkdir_failure_rollback_releases_root (PRESERVING)
      green at base AND head: when run-dir creation fails after admission,
      the rollback that pops the registry entry must actually RELEASE the
      root - a retry on the SAME root (mkdir now succeeding) is ADMITTED.
      Proves the fix cannot turn a rolled-back failure into a stuck claim.

The fixture pattern mirrors tests/unit/test_evidence_run_reuse.py (issue
#153's checks): per-test Config(unrestricted=True,
host_write_roots=[str(tmp_path)]), ej.install(get_config=...,
is_mutating=lambda name: False, screenshot=lambda *a, **k: {}), and an
autouse teardown restoring the seam tuple (ej._get_config, ej._is_mutating,
ej._screenshot) and clearing ej._RUNS under ej._RUNS_LOCK. Admission only:
no PowerShell leg, no capture, no ffmpeg, no network - exactly like the
reuse tests.
"""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from hyperv_mcp import evidencejournal as ej
from hyperv_mcp import evidenceverify
from hyperv_mcp import fsidentity
from hyperv_mcp import policy
from hyperv_mcp import vmident
from hyperv_mcp.config import Config


def _journal_cfg(tmp_path) -> Config:
    return Config(unrestricted=True, host_write_roots=[str(tmp_path)])


@pytest.fixture(autouse=True)
def _restore_seams_and_registry():
    """Undo the install() seam swap and drop any leaked registry entries.

    At base the refused starts are ACCEPTED, which leaves open runs in the
    module registry; clearing it keeps one test's base-state leak from
    counting toward another's per-agent cap (same note as the reuse tests).
    """
    saved = (ej._get_config, ej._is_mutating, ej._screenshot)
    yield
    ej._get_config, ej._is_mutating, ej._screenshot = saved
    with ej._RUNS_LOCK:
        ej._RUNS.clear()


@pytest.fixture(autouse=True)
def _stub_vm_resolution(monkeypatch):
    monkeypatch.setattr(
        vmident, "resolve",
        lambda cfg, vm_name="", vm_id="": SimpleNamespace(
            id=vm_id or "00000000-0000-0000-0000-000000000001"))


def _install(cfg: Config) -> None:
    ej.install(
        get_config=lambda: cfg,
        is_mutating=lambda name: False,
        screenshot=lambda *a, **k: {},
    )


def test_finish_waits_out_capture_contention_and_preserves_both_lines(
        tmp_path, monkeypatch):
    """A completed action keeps its journal path after long lease contention."""
    cfg = _journal_cfg(tmp_path)
    first_capture_entered = threading.Event()
    second_lease_attempted = threading.Event()
    second_lease_timed_out = threading.Event()
    release_first_capture = threading.Event()
    original_lock_fd = fsidentity._lock_fd
    captures = 0
    capture_lock = threading.Lock()

    def observe_second_lease_attempt(fd, *, timeout=5.0):
        if threading.current_thread().name != "contending-finish":
            return original_lock_fd(fd, timeout=timeout)
        second_lease_attempted.set()
        try:
            return original_lock_fd(fd, timeout=0.05)
        except OSError as exc:
            if fsidentity._is_lock_busy(exc):
                second_lease_timed_out.set()
            raise

    monkeypatch.setattr(fsidentity, "_lock_fd", observe_second_lease_attempt)

    def screenshot(*args, **kwargs):
        nonlocal captures
        with capture_lock:
            captures += 1
            number = captures
        if number == 1:
            first_capture_entered.set()
            assert release_first_capture.wait(10), "capture was not released"
        path = Path(kwargs["save_path"])
        path.write_bytes(f"frame-{number}".encode())
        return {"frame_hash": __import__("hashlib").sha256(
            path.read_bytes()).hexdigest(), "saved_path": str(path)}

    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=None)
    root = tmp_path / "long-capture-contention-root"
    started = ej.start_run(str(root), ["test-vm"])
    assert started.get("ok") is True, started
    tokens = [ej.begin("hyperv_console_press_key",
                       {"vm_name": "test-vm", "key": key})
              for key in ("a", "b")]
    assert all(tokens), tokens
    for token in tokens:
        ej.arm(token)
    ej._screenshot = screenshot

    errors = []
    first = threading.Thread(target=lambda: _finish_capture_token(
        tokens[0], errors), daemon=True)
    second = threading.Thread(target=lambda: _finish_capture_token(
        tokens[1], errors), name="contending-finish", daemon=True)
    first.start()
    assert first_capture_entered.wait(2), "first finish did not enter capture"
    second.start()
    try:
        assert second_lease_attempted.wait(2), (
            "second finish did not attempt the contended root lease")
        assert second_lease_timed_out.wait(2), (
            "second finish did not time out while acquiring the held lease")
    finally:
        release_first_capture.set()
    first.join(8)
    second.join(8)
    assert not first.is_alive() and not second.is_alive()
    assert not errors, errors
    stopped = ej.stop_run(started["run_id"])
    assert stopped.get("ok") is True, stopped
    lines = evidenceverify.journal_lines(root)
    assert {line["event_id"] for line in lines} == {
        token.event_id for token in tokens}
    assert ej.verify_run(str(root)).get("verified") is True


@pytest.mark.parametrize("phase", ["arm", "finish"])
def test_reserved_event_contention_is_journaled_and_seals(
        tmp_path, monkeypatch, phase):
    """Lease refusal before dispatch still resolves the reserved event."""
    cfg = _journal_cfg(tmp_path)
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=None)
    root = tmp_path / f"reserved-contention-{phase}"
    started = ej.start_run(str(root), ["test-vm"])
    assert started.get("ok") is True, started
    token = ej.begin("hyperv_console_press_key",
                     {"vm_name": "test-vm", "key": "enter"})
    assert token is not None and token.event_id

    original_lock_fd = fsidentity._lock_fd
    refused = {"done": False}

    def refuse_once(fd, *, timeout=5.0):
        if not refused["done"]:
            refused["done"] = True
            raise fsidentity.LockContention(11, "injected lease contention")
        return original_lock_fd(fd, timeout=timeout)

    monkeypatch.setattr(fsidentity, "_lock_fd", refuse_once)
    body_ran = []
    if phase == "arm":
        try:
            ej.arm(token)
            body_ran.append(True)
        except ej.JournalReservationRefused:
            pass
        if not token.finished:
            ej.finish(token, {"ok": False, "error": token.refusal},
                      outcome="refusal")
    else:
        ej.finish(token, {"ok": False, "error": "lease contention"},
                  outcome="refusal")

    if phase == "arm":
        assert not body_ran, "body ran after arm refused lease contention"
    monkeypatch.setattr(fsidentity, "_lock_fd", original_lock_fd)
    stopped = ej.stop_run(started["run_id"])
    assert stopped.get("ok") is True, stopped
    lines = [line for line in evidenceverify.journal_lines(root)
             if line["event_id"] == token.event_id]
    assert len(lines) == 1, lines
    assert lines[0]["dispatched"] is False, lines[0]
    assert lines[0]["outcome"] == "refusal", lines[0]
    assert ej.verify_run(str(root)).get("verified") is True


@pytest.mark.parametrize("phase", ["finish", "arm"])
def test_persistent_lease_contention_resolves_reserved_event(
        tmp_path, monkeypatch, phase):
    """Persistent contention must not strand a reserved journal event."""
    cfg = _journal_cfg(tmp_path)
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=None)
    root = tmp_path / f"persistent-contention-{phase}"
    started = ej.start_run(str(root), ["test-vm"])
    assert started.get("ok") is True, started
    token = ej.begin("hyperv_console_press_key",
                     {"vm_name": "test-vm", "key": "enter"})
    assert token is not None and token.event_id

    original_lock_fd = fsidentity._lock_fd

    def always_contend(fd, *, timeout=5.0):
        raise fsidentity.LockContention(11, "persistent injected contention")

    monkeypatch.setattr(fsidentity, "_lock_fd", always_contend)
    errors = []

    def contended_call():
        try:
            if phase == "arm":
                with pytest.raises(ej.JournalReservationRefused):
                    ej.arm(token)
            else:
                ej.finish(token, {"ok": False, "error": "lease contention"},
                          outcome="refusal")
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=contended_call, daemon=True)
    worker.start()
    worker.join(8)
    assert not worker.is_alive(), "persistent contention did not terminate"
    assert not errors, errors

    lines = [line for line in evidenceverify.journal_lines(root)
             if line["event_id"] == token.event_id]
    assert len(lines) == 1, lines
    assert lines[0]["dispatched"] is False, lines[0]
    assert lines[0]["outcome"] == "refusal", lines[0]
    monkeypatch.setattr(fsidentity, "_lock_fd", original_lock_fd)
    stopped = ej.stop_run(started["run_id"])
    assert stopped.get("ok") is True, stopped
    assert ej.verify_run(str(root)).get("verified") is True


def test_persistent_contention_preserves_dispatched_outcome(tmp_path, monkeypatch):
    cfg = _journal_cfg(tmp_path)
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=None)
    root = tmp_path / "persistent-dispatched-contention-root"
    started = ej.start_run(str(root), ["test-vm"])
    assert started.get("ok") is True, started
    token = ej.begin("hyperv_console_press_key",
                     {"vm_name": "test-vm", "key": "enter"})
    assert token is not None and token.event_id
    ej.arm(token)

    monkeypatch.setattr(
        fsidentity, "_lock_fd",
        lambda fd, *, timeout=5.0: (_ for _ in ()).throw(
            fsidentity.LockContention(11, "persistent injected contention")))
    worker = threading.Thread(
        target=lambda: ej.finish(token, {"ok": True, "value": "executed"},
                                 outcome="body"), daemon=True)
    worker.start()
    worker.join(8)
    assert not worker.is_alive(), "dispatched finish did not terminate"

    lines = [line for line in evidenceverify.journal_lines(root)
             if line["event_id"] == token.event_id]
    assert len(lines) == 1, lines
    assert lines[0]["dispatched"] is True, lines[0]
    assert lines[0]["outcome"] == "body", lines[0]
    assert lines[0]["result"] == {"ok": True, "value": "executed"}, lines[0]
    monkeypatch.setattr(fsidentity, "_lock_fd", lambda fd, *, timeout=5.0: None)
    stopped = ej.stop_run(started["run_id"])
    assert stopped.get("ok") is True, stopped


def test_contention_with_replaced_root_does_not_append_stale_path(
        tmp_path, monkeypatch):
    cfg = _journal_cfg(tmp_path)
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=None)
    root = tmp_path / "replaced-contention-root"
    started = ej.start_run(str(root), ["test-vm"])
    assert started.get("ok") is True, started
    token = ej.begin("hyperv_console_press_key",
                     {"vm_name": "test-vm", "key": "enter"})
    assert token is not None and token.event_id
    original_lock = fsidentity._lock_fd

    def contend(fd, *, timeout=5.0):
        raise fsidentity.LockContention(11, "injected contention")

    monkeypatch.setattr(fsidentity, "_lock_fd", contend)
    # Let the first identity open succeed so the contention hook runs; every
    # later open reports a changed root identity, so the contention retry
    # raises IdentityError (the R33 path) instead of reaching the unlocked
    # fallback. The rename-free hook avoids the Windows operation-lease
    # delete-sharing denial (fsidentity.py:156).
    real_open_identity = fsidentity._open_identity
    opens = []

    def fail_after_first(path, **kwargs):
        opens.append(path)
        if len(opens) > 1:
            raise fsidentity.IdentityError("identity changed")
        return real_open_identity(path, **kwargs)

    monkeypatch.setattr(fsidentity, "_open_identity", fail_after_first)
    errors = []

    def contended_finish():
        try:
            ej.finish(token, {"ok": False, "error": "failed"},
                      outcome="refusal")
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=contended_finish, daemon=True)
    worker.start()
    worker.join(8)
    assert not worker.is_alive(), "replaced-root finish did not terminate"
    assert len(opens) >= 2, opens
    assert errors and isinstance(errors[0], fsidentity.IdentityError), errors
    # The durable failure record must exist on disk AND carry the event.
    failure_dir = evidenceverify._run_dir(
        cfg, started["run_id"]) / "failures"
    persisted = [p for p in failure_dir.glob("*.json")
                 if token.event_id in p.name]
    assert persisted, "identity change during contention left no failure record"
    doc = json.loads(persisted[0].read_text())
    assert doc["event_id"] == token.event_id, doc
    assert "identity" in str(doc["error"]).lower(), doc
    # The reserved event was never appended to the journal.
    current_lines = [line for line in evidenceverify.journal_lines(root)
                     if line["event_id"] == token.event_id]
    assert current_lines == [], current_lines
    assert token.finished
    monkeypatch.setattr(fsidentity, "_lock_fd", original_lock)


def _finish_capture_token(token, errors):
    try:
        ej.finish(token, {"ok": True})
    except BaseException as exc:
        errors.append(exc)


def test_early_failed_start_barrier_is_recoverable(tmp_path, monkeypatch):
    """A barrier after identity lookup fails still records the attempt ID."""
    if os.name != "posix":
        pytest.skip("POSIX barrier recovery contract")
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "early-failure-barrier-root"

    def fail_identity_lookup(*args, **kwargs):
        raise OSError("injected failure before identity assignment")

    def fail_child_cleanup(*args, **kwargs):
        raise OSError("injected cleanup failure")

    monkeypatch.setattr(evidenceverify, "find_run_by_dir", fail_identity_lookup)
    monkeypatch.setattr(fsidentity, "_remove_bound_empty_child", fail_child_cleanup)
    failed = ej.start_run(str(root), ["test-vm"])
    assert failed.get("ok") is False, failed

    transitions = evidenceverify.verifier_root(cfg) / "transitions"
    barrier = next(
        doc for path in transitions.glob("*.json")
        if (doc := json.loads(path.read_text(encoding="utf-8")))
        and doc.get("phase") == "barrier"
        and doc.get("root") == str(root))
    assert barrier["run_id"] in fsidentity.find_aborted_run_dirs(cfg)

    parked = root.with_name("parked-early-failure-root")
    root.rename(parked)
    fsidentity.recover_parked_root(
        cfg, root, parked, barrier["transition_id"])
    assert not fsidentity.has_root_barrier(cfg, root)


def test_wrong_parked_identity_does_not_publish_aborted_record(
        tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX barrier recovery contract")
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "wrong-parked-identity-root"

    def fail_identity_lookup(*args, **kwargs):
        raise OSError("injected failure before identity assignment")

    def fail_child_cleanup(*args, **kwargs):
        raise OSError("injected cleanup failure")

    original_abort = fsidentity.Transition.abort

    def interrupt_abort(transition):
        if transition.doc.get("run_id"):
            raise OSError("injected interruption after barrier publication")
        return original_abort(transition)

    monkeypatch.setattr(evidenceverify, "find_run_by_dir", fail_identity_lookup)
    monkeypatch.setattr(fsidentity, "_remove_bound_empty_child", fail_child_cleanup)
    monkeypatch.setattr(fsidentity.Transition, "abort", interrupt_abort)
    with pytest.raises(fsidentity.IdentityError, match="injected interruption"):
        ej.start_run(str(root), ["test-vm"])

    transitions = evidenceverify.verifier_root(cfg) / "transitions"
    barrier = next(
        doc for path in transitions.glob("*.json")
        if (doc := json.loads(path.read_text(encoding="utf-8")))
        and doc.get("phase") == "barrier" and doc.get("root") == str(root))
    assert barrier["run_id"] not in fsidentity.find_aborted_run_dirs(cfg)

    monkeypatch.setattr(fsidentity.Transition, "abort", original_abort)
    displaced = root.with_name("displaced-original-root")
    parked = root.with_name("wrong-parked-root")
    root.rename(displaced)
    parked.mkdir()
    with pytest.raises(fsidentity.IdentityError, match="parked identity"):
        fsidentity.recover_parked_root(cfg, root, parked, barrier["transition_id"])
    assert barrier["run_id"] not in fsidentity.find_aborted_run_dirs(cfg)


def test_barrier_recovers_when_aborted_record_publication_is_interrupted(
        tmp_path, monkeypatch):
    """Recovery repairs the gap after barrier publication."""
    if os.name != "posix":
        pytest.skip("POSIX barrier recovery contract")
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "interrupted-aborted-record-root"

    def fail_identity_lookup(*args, **kwargs):
        raise OSError("injected failure before identity assignment")

    def fail_child_cleanup(*args, **kwargs):
        raise OSError("injected cleanup failure")

    original_abort = fsidentity.Transition.abort

    def interrupt_abort(transition):
        if transition.doc.get("run_id"):
            raise OSError("injected interruption after barrier publication")
        return original_abort(transition)

    monkeypatch.setattr(evidenceverify, "find_run_by_dir", fail_identity_lookup)
    monkeypatch.setattr(fsidentity, "_remove_bound_empty_child", fail_child_cleanup)
    monkeypatch.setattr(fsidentity.Transition, "abort", interrupt_abort)
    with pytest.raises(fsidentity.IdentityError, match="injected interruption"):
        ej.start_run(str(root), ["test-vm"])

    transitions = evidenceverify.verifier_root(cfg) / "transitions"
    barrier_path = next(
        path for path in transitions.glob("*.json")
        if (doc := json.loads(path.read_text(encoding="utf-8")))
        and doc.get("phase") == "barrier" and doc.get("root") == str(root))
    barrier = json.loads(barrier_path.read_text(encoding="utf-8"))
    assert barrier["run_id"] not in fsidentity.find_aborted_run_dirs(cfg)

    monkeypatch.setattr(fsidentity.Transition, "abort", original_abort)
    parked = root.with_name("parked-interrupted-abort-root")
    root.rename(parked)
    fsidentity.recover_parked_root(cfg, root, parked, barrier["transition_id"])
    assert barrier["run_id"] in fsidentity.find_aborted_run_dirs(cfg)
    assert not fsidentity.has_root_barrier(cfg, root)


def test_overlapping_calls_preserve_both_journal_lines_and_seal(tmp_path):
    """Calls that overlap in capture wait for the root lease, then both record."""
    cfg = _journal_cfg(tmp_path)
    captures = 0
    capture_lock = threading.Lock()
    first_capture_entered = threading.Event()
    release_first_capture = threading.Event()

    def screenshot(*args, **kwargs):
        nonlocal captures
        with capture_lock:
            captures += 1
            call_number = captures
        if call_number == 1:
            first_capture_entered.set()
            assert release_first_capture.wait(5), "first capture was not released"
        path = Path(kwargs["save_path"])
        path.write_bytes(f"frame-{call_number}".encode())
        return {"frame_hash": __import__("hashlib").sha256(
            path.read_bytes()).hexdigest(), "saved_path": str(path)}

    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=screenshot)
    root = tmp_path / "overlapping-capture-root"
    started = ej.start_run(str(root), ["test-vm"])
    assert started.get("ok") is True, started
    tokens = [ej.begin("hyperv_console_press_key",
                       {"vm_name": "test-vm", "key": key})
              for key in ("a", "b")]
    assert all(tokens), tokens
    errors = []

    def call(token):
        try:
            ej.arm(token)
            ej.finish(token, {"ok": True})
        except BaseException as exc:
            errors.append(exc)

    first = threading.Thread(target=call, args=(tokens[0],), daemon=True)
    second = threading.Thread(target=call, args=(tokens[1],), daemon=True)
    first.start()
    assert first_capture_entered.wait(2), "first call did not enter capture"
    second.start()
    try:
        time.sleep(0.05)
        assert second.is_alive(), "second call did not contend for root lease"
    finally:
        release_first_capture.set()
    first.join(5)
    second.join(5)
    assert not first.is_alive() and not second.is_alive()
    assert not errors, errors
    stopped = ej.stop_run(started["run_id"])
    assert stopped.get("ok") is True, stopped
    lines = evidenceverify.journal_lines(root)
    assert {line["event_id"] for line in lines} == {
        token.event_id for token in tokens}
    assert ej.verify_run(str(root)).get("verified") is True


def test_concurrent_same_root_starts_admit_exactly_one(tmp_path):
    cfg = _journal_cfg(tmp_path)
    _install(cfg)

    root = tmp_path / "race-root"
    barrier = threading.Barrier(2)
    results: list[dict] = []

    def racer() -> None:
        try:
            barrier.wait(timeout=15)
            results.append(ej.start_run(str(root), ["test-vm"]))
        except BaseException as exc:  # diagnostics; asserted on below
            results.append({"ok": False,
                            "error": f"racer thread failed: {exc!r}",
                            "error_class": "invalid"})

    threads = [threading.Thread(target=racer, daemon=True) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert not any(t.is_alive() for t in threads), (
        "a racer thread did not finish within the 15 s join timeout")

    assert len(results) == 2, results
    admitted = [r for r in results if r.get("ok") is True]
    refused = [r for r in results if r.get("ok") is not True]
    assert len(admitted) == 1, (
        "exactly one racer must be admitted on a fresh run root; "
        f"outcomes: {results!r}")
    assert len(refused) == 1, results
    assert refused[0].get("error_class") == "invalid", refused[0]
    assert "already in use by run" in refused[0].get("error", ""), (
        "the refusal must name the run root as claimed by a live run "
        f"(error text contract: 'already in use by run <id-prefix>'); "
        f"got: {refused[0].get('error', '')!r}")

    # The admitted run created its frames dir; the refused call created
    # nothing extra - after both calls the root holds exactly the admitted
    # run's set: the frames dir only.
    assert (root / "frames").is_dir(), (
        "the admitted run must create its frames directory")
    entries = sorted(p.name for p in root.iterdir())
    assert entries == ["frames"], (
        "the root must hold exactly the admitted run's frames dir (the "
        f"refused start must create nothing); got: {entries}")


def test_sequential_second_start_on_claimed_root_refused(tmp_path):
    cfg = _journal_cfg(tmp_path)
    _install(cfg)

    root = tmp_path / "seq-root"
    first = ej.start_run(str(root), ["test-vm"])
    assert first.get("ok") is True, first

    second = ej.start_run(str(root), ["test-vm"])
    assert second.get("ok") is False, (
        "a second start_run on a root already claimed by a LIVE run must "
        f"be refused; it accepted it: {second!r}")
    assert second.get("error_class") == "invalid", second
    assert f"already in use by run {first['run_id'][:8]}" in second.get(
        "error", ""), (
        "the refusal must name the claiming run's OWN id prefix "
        f"(error text contract: 'already in use by run <id-prefix>' with "
        f"the admitted run's id {first['run_id'][:8]!r}); got: "
        f"{second.get('error', '')!r}")

    # No second frames dir / nothing extra under the claimed root, and no
    # extra registry entry: exactly the admitted run's one entry remains.
    assert (root / "frames").is_dir(), (
        "the admitted run's frames directory must exist")
    entries = sorted(p.name for p in root.iterdir())
    assert entries == ["frames"], (
        f"the refused start must not add anything under the claimed root; "
        f"got: {entries}")
    with ej._RUNS_LOCK:
        assert len(ej._RUNS) == 1, (
            "a refused start must not leave a second registry entry; "
            f"registry size: {len(ej._RUNS)}")

    # Negative control (review round: overreach): a DIFFERENT root must
    # stay admissible while the first root is claimed — a refusal that is
    # too broad would silently take the feature down. Runs after the
    # registry-size assertion above (which pins the post-refusal state).
    other = ej.start_run(str(tmp_path / "other-root"), ["test-vm"])
    assert other.get("ok") is True, (
        "a start on an UNclaimed root must stay admissible while another "
        f"root is claimed (the refusal must not be over-broad); got: "
        f"{other!r}")


def _canonical_root(cfg: Config, root: Path) -> Path:
    """The run root exactly as start_run computes it (same host-write gate
    and exists-prefix resolution), so a seeded claim sits on the very path
    the uniqueness check compares against."""
    canonical = policy.check_host_write(cfg, str(root))
    return Path(str(canonical.exists_prefix_resolved or str(root)))


def _seed_registry_run(cfg: Config, root: Path, state: str):
    """Insert a registry entry claiming `root` the way start_run's
    admission block does (run_id, _Run under _RUNS_LOCK), pinned to
    `state` ("initializing"/"closing") to model the mid-flight windows
    where the claiming run is not yet (or no longer) open."""
    run_id = uuid.uuid4().hex
    run = ej._Run(run_id, _canonical_root(cfg, root), ej.current_agent(),
                  [], False, ("test-volume", "test-file"))
    run.state = state
    with ej._RUNS_LOCK:
        ej._RUNS[run_id] = run
    return run_id, run


def test_same_root_refused_while_first_initializing(tmp_path):
    cfg = _journal_cfg(tmp_path)
    _install(cfg)

    root = tmp_path / "initializing-root"
    run_id, run = _seed_registry_run(cfg, root, "initializing")

    res = ej.start_run(str(root), ["test-vm"])
    assert res.get("ok") is False, (
        "a start_run on a root already claimed by a LIVE run still in "
        f"'initializing' (between registry insert and dir creation) must "
        f"be refused; it admitted it: {res!r}")
    assert res.get("error_class") == "invalid", res
    assert "already in use by run" in res.get("error", ""), (
        "the refusal must name the claiming run (error text contract: "
        f"'already in use by run <id-prefix>'); got: "
        f"{res.get('error', '')!r}")

    # The refusal happened BEFORE the registry: the seeded claim must be
    # untouched - not removed, not replaced, no second entry added.
    with ej._RUNS_LOCK:
        assert ej._RUNS.get(run_id) is run, (
            "the refusal must not remove or replace the seeded claim; "
            f"registry: {dict(ej._RUNS)!r}")
        assert len(ej._RUNS) == 1, (
            "the refused start must not add a registry entry; registry "
            f"size: {len(ej._RUNS)}")


def test_same_root_refused_while_first_closing(tmp_path):
    cfg = _journal_cfg(tmp_path)
    _install(cfg)

    root = tmp_path / "closing-root"
    run_id, run = _seed_registry_run(cfg, root, "closing")

    res = ej.start_run(str(root), ["test-vm"])
    assert res.get("ok") is False, (
        "a start_run on a root already claimed by a LIVE run in 'closing' "
        "(stop_run's finalize window) must be refused; it admitted it: "
        f"{res!r}")
    assert res.get("error_class") == "invalid", res
    assert "already in use by run" in res.get("error", ""), (
        "the refusal must name the claiming run (error text contract: "
        f"'already in use by run <id-prefix>'); got: "
        f"{res.get('error', '')!r}")

    with ej._RUNS_LOCK:
        assert ej._RUNS.get(run_id) is run, (
            "the refusal must not remove or replace the seeded claim; "
            f"registry: {dict(ej._RUNS)!r}")
        assert len(ej._RUNS) == 1, (
            "the refused start must not add a registry entry; registry "
            f"size: {len(ej._RUNS)}")


def test_cross_agent_root_uniqueness(tmp_path):
    """Review round (swarm-pr-review): the uniqueness loop is deliberately
    CROSS-agent (no `r.agent == ag` filter — unlike the per-agent cap check
    above it), and that scope is the fix's core invariant. RED at base only
    in the sense that any agent-filter regression would re-admit here: this
    test pins the cross-agent refusal so a copy-paste `and r.agent == ag`
    regression cannot pass the suite."""
    cfg = _journal_cfg(tmp_path)
    _install(cfg)

    root = tmp_path / "cross-agent-root"
    first = ej.start_run(str(root), ["test-vm"], agent="agent-a")
    assert first.get("ok") is True, first

    second = ej.start_run(str(root), ["test-vm"], agent="agent-b")
    assert second.get("ok") is False, (
        "a DIFFERENT agent's start_run on a root claimed by another "
        "agent's live run must still be refused (uniqueness is "
        f"cross-agent, not per-agent); it accepted it: {second!r}")
    assert second.get("error_class") == "invalid", second
    assert f"already in use by run {first['run_id'][:8]}" in second.get(
        "error", ""), (
        "the cross-agent refusal must name the owning run's id prefix; "
        f"got: {second.get('error', '')!r}")


def test_posix_quarantine_does_not_move_replacement_installed_after_readlink(
        tmp_path, monkeypatch):
    """The POSIX cleanup path must not move a replacement via readlink."""
    from types import SimpleNamespace

    root = tmp_path / "posix-bound-root"
    root.mkdir()
    (root / "original.txt").write_text("owned", encoding="utf-8")
    expected = ("volume", "original")
    owned = tmp_path / "owned-root"
    quarantine = tmp_path / "quarantined-root"
    calls: list[tuple[Path, Path]] = []
    readlink_calls: list[str] = []

    def swap_during_readlink(path):
        readlink_calls.append(path)
        root.rename(owned)
        root.mkdir()
        (root / "replacement.txt").write_text("caller data", encoding="utf-8")
        return str(root)

    def path_move(source, destination, **kwargs):
        calls.append((Path(source), Path(destination)))
        Path(source).rename(destination)

    monkeypatch.setattr(fsidentity, "_handle_identity", lambda handle: expected)
    monkeypatch.setattr(fsidentity, "os", SimpleNamespace(
        name="posix", readlink=swap_during_readlink))
    monkeypatch.setattr(fsidentity, "_no_replace_move", path_move)

    with pytest.raises(fsidentity.IdentityError):
        fsidentity._move_bound_directory(42, root, quarantine, expected)

    assert not readlink_calls, "cleanup converted the handle back to a pathname"
    assert not calls, "cleanup attempted a pathname-based rename"
    assert (root / "original.txt").read_text(encoding="utf-8") == "owned"
    assert not owned.exists()
    assert not quarantine.exists(), "quarantine moved a replacement root"


def test_cleanup_does_not_move_replacement_root(tmp_path, monkeypatch):
    """A replacement object must stay at the caller-visible root path."""
    cfg = _journal_cfg(tmp_path)
    root = tmp_path / "replace-root"
    root.mkdir()
    original = fsidentity.root_identity(root)
    context = fsidentity.CreationContext(cfg, root)
    context.retain(root)
    fsidentity._close_root(context._bound_handle)
    context._bound_handle = None
    context._owned_root = False

    root.rename(tmp_path / "owned-root")
    root.mkdir()
    (root / "replacement.txt").write_text("unrelated", encoding="utf-8")
    replacement = fsidentity.root_identity(root)

    moved: list[tuple[Path, Path]] = []
    real_move = fsidentity._no_replace_move

    def record_move(source, destination):
        moved.append((Path(source), Path(destination)))
        return real_move(source, destination)

    monkeypatch.setattr(fsidentity, "_no_replace_move", record_move)
    context.cleanup()

    assert (root / "replacement.txt").read_text(encoding="utf-8") == "unrelated"
    assert moved == [], "identity mismatch must be detected before any move"
    assert fsidentity.root_identity(root) == replacement
    assert fsidentity.root_identity(tmp_path / "owned-root") == original


def test_run_stop_drains_before_taking_identity_lease(tmp_path, monkeypatch):
    """A finishing worker must not contend with stop's drain lease."""
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    ej._is_mutating = lambda name: True
    root = tmp_path / "cross-thread-stop"
    started = ej.start_run(str(root), ["test-vm"])
    assert started.get("ok") is True, started
    token = ej.begin("hyperv_console_press_key", {"vm_name": "test-vm", "key": "enter"})
    assert token is not None
    ej.arm(token)
    with ej._RUNS_LOCK:
        run = ej._RUNS[started["run_id"]]
    assert run.inflight == 1

    finishing = threading.Event()
    finish_result: list[BaseException | None] = []

    def finish_on_worker():
        finishing.set()
        try:
            ej.finish(token, {"ok": True})
            finish_result.append(None)
        except BaseException as exc:
            finish_result.append(exc)

    original_drain = ej._drain
    worker: threading.Thread | None = None
    drain_calls = 0

    def start_worker_while_draining(draining_run, deadline_s=5.0):
        nonlocal worker, drain_calls
        drain_calls += 1
        if worker is None:
            worker = threading.Thread(target=finish_on_worker, daemon=True)
            worker.start()
            assert finishing.wait(1.0)
            worker.join(1.0)
            assert not worker.is_alive(), "finish could not acquire its lease during drain"
        return original_drain(draining_run, deadline_s=deadline_s)

    monkeypatch.setattr(ej, "_drain", start_worker_while_draining)
    stopped = ej.stop_run(started["run_id"])
    if worker is not None:
        worker.join(1.0)
    assert drain_calls >= 1
    assert finish_result == [None], finish_result
    assert stopped.get("ok") is True, stopped
    assert ej.verify_run(str(root)).get("verified") is True


def test_cleanup_pins_root_identity_until_quarantine_move(tmp_path, monkeypatch):
    """Cleanup must move the retained root object, not a replacement path."""
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "pinned-root"
    root.mkdir()
    context = fsidentity.CreationContext(cfg, root)
    context.begin()
    original_identity = context.retain(root)
    destinations: list[Path] = []

    def bound_move(handle, source, destination, expected):
        assert expected == original_identity
        destinations.append(Path(destination))
        fsidentity._close_root(handle)
        context._bound_handle = None
        Path(source).rename(destination)

    monkeypatch.setattr(fsidentity, "_move_bound_directory", bound_move)
    context.cleanup()

    if os.name == "nt":
        assert destinations, "cleanup did not use the retained object handle"
        assert not root.exists(), "the retained root was not moved"
        assert destinations[0].is_dir()
        assert fsidentity.root_identity(destinations[0]) == original_identity
    elif os.name == "posix":
        assert not destinations, "POSIX cleanup must not rename by pathname"
        assert root.is_dir(), "unprovable POSIX cleanup must preserve the root"
        assert fsidentity.has_root_barrier(cfg, root), (
            "unprovable POSIX cleanup must block future admission")
        assert context._bound_handle is None
        blocked = ej.start_run(str(root), ["test-vm"])
        assert blocked.get("ok") is False, blocked
        assert "barrier" in blocked.get("error", "").lower(), blocked
    else:
        pytest.skip(f"root cleanup semantics are not defined for os.name={os.name!r}")


def test_stop_recovers_partial_claim_release_before_cached_success(
        tmp_path, monkeypatch):
    """A retry completes a partial release instead of returning final.json."""
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    ej._is_mutating = lambda name: True
    root = tmp_path / "release-retry-root"
    started = ej.start_run(str(root), ["test-vm"])
    assert started.get("ok") is True, started
    token = ej.begin("hyperv_console_press_key", {"vm_name": "test-vm", "key": "enter"})
    assert token is not None
    ej.arm(token)
    ej.finish(token, {"ok": True})

    identity = evidenceverify.root_identity(root)
    identity_claim = evidenceverify._identity_claim_path(cfg, identity)
    real_move = fsidentity._no_replace_move
    identity_attempts = {"count": 0}

    def fail_identity_once(source, destination):
        if Path(source) == identity_claim:
            identity_attempts["count"] += 1
            if identity_attempts["count"] == 1:
                raise OSError("injected second claim move failure")
        return real_move(source, destination)

    monkeypatch.setattr(fsidentity, "_no_replace_move", fail_identity_once)
    first = ej.stop_run(started["run_id"])
    assert first.get("ok") is False, first
    assert first.get("retryable") is True, first
    assert not evidenceverify._root_claim_path(cfg, root).exists()
    assert identity_claim.is_file()
    assert not evidenceverify.read_final(cfg, started["run_id"]), (
        "final success must not be persisted before claim release completes")

    retried = ej.stop_run(started["run_id"])
    assert identity_attempts["count"] == 2, (
        "retry returned a cached result before completing claim release")
    assert retried.get("ok") is True, retried
    assert not evidenceverify._root_claim_path(cfg, root).exists()
    assert not identity_claim.exists()


def test_close_heartbeat_does_not_hold_root_lease_during_refresh(
        tmp_path, monkeypatch):
    """Heartbeat I/O must not keep the exclusive root lease from finish."""
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    ej._is_mutating = lambda name: True
    root = tmp_path / "heartbeat-lease-root"
    started = ej.start_run(str(root), ["test-vm"])
    token = ej.begin("hyperv_console_press_key", {"vm_name": "test-vm", "key": "enter"})
    assert token is not None
    ej.arm(token)

    entered_refresh = threading.Event()
    release_refresh = threading.Event()
    monkeypatch.setattr(evidenceverify, "CLAIM_HEARTBEAT_S", 0.01)
    real_write = evidenceverify._write_close_claim

    def blocked_write(*args, **kwargs):
        entered_refresh.set()
        assert release_refresh.wait(5), "test did not release heartbeat"
        return real_write(*args, **kwargs)

    monkeypatch.setattr(evidenceverify, "_write_close_claim", blocked_write)
    heartbeat = evidenceverify.ClaimHeartbeat(cfg, started["run_id"], "beat", leased=True)
    heartbeat.start()
    assert entered_refresh.wait(2), "heartbeat did not reach its write"
    finish_error: BaseException | None = None
    try:
        ej.finish(token, {"ok": True})
    except BaseException as exc:
        finish_error = exc
    finally:
        release_refresh.set()
        heartbeat.stop()
    assert finish_error is None, f"heartbeat blocked finish: {finish_error!r}"
    assert ej.stop_run(started["run_id"]).get("ok") is True


def test_wait_for_final_probe_overlaps_bound_writer_without_blocking_it(
        tmp_path, monkeypatch):
    """A live close probe and bound writer overlap; both see the final result."""
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    ej._is_mutating = lambda name: True
    ej._screenshot = None
    root = tmp_path / "wait-lease-root"
    started = ej.start_run(str(root), ["test-vm"])
    agent = "wait-probe-test-agent"
    with ej._RUNS_LOCK:
        ej._RUNS[started["run_id"]].agent = agent
    token = ej.begin("hyperv_console_press_key", {"vm_name": "test-vm", "key": "enter"},
                     agent=agent)
    assert token is not None
    ej.arm(token)

    entered_read = threading.Event()
    release_read = threading.Event()
    real_read = evidenceverify.read_final

    def blocked_read(*args, **kwargs):
        if threading.current_thread().name == "final-waiter":
            entered_read.set()
            assert release_read.wait(5), "test did not release the waiting reader"
        return real_read(*args, **kwargs)

    monkeypatch.setattr(evidenceverify, "read_final", blocked_read)
    probe_entered = threading.Event()
    release_probe = threading.Event()
    real_probe = evidenceverify.probe_close_claim

    def blocked_probe(*args, **kwargs):
        if threading.current_thread().name == "final-waiter":
            probe_entered.set()
            assert release_probe.wait(5), "test did not release the close-claim probe"
            return False
        return real_probe(*args, **kwargs)

    monkeypatch.setattr(evidenceverify, "probe_close_claim", blocked_probe)
    waited: list[dict | None] = []
    waiter = threading.Thread(
        target=lambda: waited.append(
            evidenceverify.wait_for_final(cfg, started["run_id"], timeout=3)),
        name="final-waiter", daemon=True)
    waiter.start()
    assert entered_read.wait(2), "waiter did not reach the final-result poll"
    release_read.set()
    assert probe_entered.wait(2), "waiter did not enter the close-claim probe"

    writer_done = threading.Event()
    writer_results: list[dict] = []
    writer_errors: list[BaseException] = []
    probe_overlap_verified = threading.Event()

    def finish_and_close():
        try:
            ej.finish(token, {"ok": True})
            probe_overlap_verified.set()
            writer_results.append(ej.stop_run(started["run_id"]))
        except BaseException as exc:
            writer_errors.append(exc)
        finally:
            writer_done.set()

    writer = threading.Thread(target=finish_and_close, daemon=True)
    writer.start()
    try:
        assert writer_done.wait(2), (
            "the close-claim probe blocked a bound writer from finishing")
        assert probe_overlap_verified.is_set(), (
            "bound writer did not finish while the close probe was held open")
        assert not writer_errors, writer_errors
        assert writer_results, writer_results
    finally:
        release_probe.set()
        release_read.set()
        writer.join(2)
        waiter.join(3)

    assert not writer.is_alive(), "bound writer did not stop"
    assert not waiter.is_alive(), "waiter did not stop"
    assert waited == [None], waited


def test_failed_created_root_removes_only_owned_empty_root(tmp_path, monkeypatch):
    """A provably owned, empty root is removed so the same path can retry."""
    cfg = _journal_cfg(tmp_path)
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=lambda *a, **k: {})
    root = tmp_path / "owned-empty-root"
    real_find = evidenceverify.find_run_by_dir

    def fail_after_root_create(*args, **kwargs):
        raise OSError("injected failure before frames creation")

    monkeypatch.setattr(evidenceverify, "find_run_by_dir", fail_after_root_create)
    failed = ej.start_run(str(root), ["test-vm"])
    assert failed.get("ok") is False, failed
    monkeypatch.setattr(evidenceverify, "find_run_by_dir", real_find)
    if os.name == "posix":
        assert root.is_dir(), "an unprovable POSIX removal must preserve the root"
        assert fsidentity.has_root_barrier(cfg, root), (
            "unprovable POSIX removal did not install an admission barrier")
        retried = ej.start_run(str(root), ["test-vm"])
        assert retried.get("ok") is False, retried
        assert "barrier" in retried.get("error", "").lower()
    else:
        assert not root.exists(), "failed start left its owned empty root behind"
        retried = ej.start_run(str(root), ["test-vm"])
        assert retried.get("ok") is True, retried


def test_cleanup_preserves_replacement_at_created_root_path(tmp_path, monkeypatch):
    """Failed-start cleanup never removes a different root object."""
    if os.name != "posix":
        pytest.skip("POSIX root replacement is exercised with a live fd")
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "owned-replaced-root"
    owned = None
    moved = tmp_path / "original-root-object"
    replacement = None

    def replace_after_retain(creation, path):
        nonlocal owned, replacement
        identity = original_retain(creation, path)
        owned = identity
        path.rename(moved)
        path.mkdir()
        (path / "replacement.txt").write_text("foreign", encoding="utf-8")
        replacement = fsidentity.root_identity(path)
        return identity

    original_retain = fsidentity.CreationContext.retain
    monkeypatch.setattr(fsidentity.CreationContext, "retain", replace_after_retain)
    monkeypatch.setattr(evidenceverify, "find_run_by_dir",
                        lambda *args, **kwargs: (_ for _ in ()).throw(
                            OSError("injected failure after root creation")))
    failed = ej.start_run(str(root), ["test-vm"])
    assert failed.get("ok") is False, failed
    assert fsidentity.root_identity(root) == replacement
    assert (root / "replacement.txt").read_text(encoding="utf-8") == "foreign"
    assert fsidentity.root_identity(moved) == owned


def test_failed_start_does_not_remove_replaced_frames_directory(
        tmp_path, monkeypatch):
    """Cleanup must not remove a foreign empty replacement frames directory."""
    cfg = _journal_cfg(tmp_path)
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=lambda *a, **k: {})
    root = tmp_path / "frames-replacement-root"
    root.mkdir()
    frames = root / "frames"
    original_frames = root / "created-frames"
    marker = root / "replacement-marker"
    installed = {"done": False}
    real_mkdir = Path.mkdir

    def replace_after_create(path, *args, **kwargs):
        result = real_mkdir(path, *args, **kwargs)
        if Path(path).name == "frames" and not installed["done"]:
            installed["done"] = True
            Path(path).rename(original_frames)
            Path(path).mkdir()
            marker.write_text("replacement installed", encoding="utf-8")
            replacement = fsidentity._child_identity(
                fsidentity._ACTIVE_LEASE.get().handle, root, "frames")
            Path(path)._test_replacement_identity = replacement
        return result

    def fail_run_record(*args, **kwargs):
        raise OSError("injected failure after frames identity was captured")

    monkeypatch.setattr(Path, "mkdir", replace_after_create)
    monkeypatch.setattr(evidenceverify, "create_run", fail_run_record)
    failed = ej.start_run(str(root), ["test-vm"])

    assert failed.get("ok") is False, failed
    assert installed["done"] is True
    assert original_frames.is_dir(), "test-owned original frames dir vanished"
    assert marker.is_file(), "test replacement marker vanished"
    assert frames.is_dir(), "replacement frames path disappeared"


def test_failed_start_child_cleanup_refuses_check_remove_replacement(
        tmp_path, monkeypatch):
    """Do not remove a replacement installed at the check/remove boundary."""
    if os.name != "posix":
        pytest.skip("POSIX child cleanup race is exercised with a live fd")
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "child-cleanup-race-root"
    frames = root / "frames"
    original_frames = root / "original-frames"
    replacement_installed = {"value": False}
    name_checks = {"count": 0}
    real_stat = os.stat

    def replace_after_name_check(path, *args, **kwargs):
        result = real_stat(path, *args, **kwargs)
        if (path == "frames" and kwargs.get("dir_fd") is not None
                and kwargs.get("follow_symlinks") is False):
            name_checks["count"] += 1
            if name_checks["count"] == 2:
                frames.rename(original_frames)
                frames.mkdir()
                replacement_installed["value"] = True
        return result

    def fail_run_record(*args, **kwargs):
        raise OSError("injected failure after frames identity was captured")

    monkeypatch.setattr(os, "stat", replace_after_name_check)
    monkeypatch.setattr(evidenceverify, "create_run", fail_run_record)
    failed = ej.start_run(str(root), ["test-vm"])

    assert failed.get("ok") is False, failed
    assert replacement_installed["value"] is True, (
        "test did not install the replacement during identity cleanup")
    assert frames.is_dir(), "replacement directory was removed by failed cleanup"
    assert original_frames.is_dir(), "owned directory should remain intact"
    assert fsidentity.has_root_barrier(cfg, root), (
        "unprovable child cleanup did not leave an admission barrier")


@pytest.mark.parametrize("phase", ["pre-create", "bound"])
def test_start_refuses_incomplete_transition_records(tmp_path, phase):
    """A crashed non-terminal transition blocks root admission."""
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / f"incomplete-{phase}-root"
    transitions = evidenceverify.verifier_root(cfg) / "transitions"
    transitions.mkdir(parents=True, exist_ok=True)
    root_key = os.path.normcase(os.path.realpath(os.fspath(root)))
    extension = "JSON" if os.name == "nt" else "json"
    record = transitions / f"leftover-{phase}.{extension}"
    record.write_text(
        json.dumps({"transition_id": f"leftover-{phase}", "root_key": root_key,
                    "root": str(root), "phase": phase,
                    "identity": None, "claims": [], "quarantines": {}}),
        encoding="utf-8")

    refused = ej.start_run(str(root), ["test-vm"])

    assert refused.get("ok") is False, refused
    assert refused.get("error_class") == "invalid", refused
    assert "unresolved" in refused.get("error", "").lower(), refused
    assert not root.exists(), "root was created despite an incomplete transition"


def test_durable_run_with_unprovable_child_cleanup_keeps_barrier_and_aborted_record(
        tmp_path, monkeypatch):
    """Durability does not prove cleanup of the created child succeeded."""
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "durable-child-cleanup-barrier-root"
    root.mkdir()
    real_create = evidenceverify.create_run

    def fail_child_cleanup(*args, **kwargs):
        raise fsidentity.IdentityError("injected unprovable child cleanup")

    def create_then_fail(*args, **kwargs):
        result = real_create(*args, **kwargs)
        raise OSError("injected failure after durable run record")

    monkeypatch.setattr(fsidentity, "_remove_bound_empty_child",
                        fail_child_cleanup)
    monkeypatch.setattr(evidenceverify, "create_run", create_then_fail)

    failed = ej.start_run(str(root), ["test-vm"])

    assert failed.get("ok") is False, failed
    failed_doc = next(doc for doc in evidenceverify._run_docs(cfg)
                      if Path(doc.get("run_dir", "")) == root)
    assert fsidentity.has_root_barrier(cfg, root), (
        "durable run record must not suppress the cleanup admission barrier")
    assert failed_doc["run_id"] in fsidentity.find_aborted_run_dirs(cfg), (
        "failed durable run must remain discoverable as aborted")
    retried = ej.start_run(str(root), ["test-vm"])
    assert retried.get("ok") is False, retried
    assert "barrier" in retried.get("error", "").lower(), retried


def test_barriered_owned_root_cleanup_closes_retained_handle(
        tmp_path, monkeypatch):
    """Installing a barrier must not skip retained-handle cleanup."""
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "barriered-owned-root"
    retained = {}
    closed_handles = []
    real_retain = fsidentity.CreationContext.retain
    real_close = fsidentity._close_root

    def capture_retain(context, path):
        identity = real_retain(context, path)
        retained["context"] = context
        retained["handle"] = context._bound_handle
        return identity

    def record_close(handle):
        closed_handles.append(handle)
        return real_close(handle)

    def fail_child_cleanup(*args, **kwargs):
        raise fsidentity.IdentityError("injected unprovable child cleanup")

    def fail_run_record(*args, **kwargs):
        raise OSError("injected failure before durable run record")

    def fail_root_quarantine(*args, **kwargs):
        raise fsidentity.IdentityError("injected unprovable root quarantine")

    monkeypatch.setattr(fsidentity.CreationContext, "retain", capture_retain)
    monkeypatch.setattr(fsidentity, "_move_bound_directory",
                        fail_root_quarantine)
    monkeypatch.setattr(fsidentity, "_close_root", record_close)
    monkeypatch.setattr(fsidentity, "_remove_bound_empty_child",
                        fail_child_cleanup)
    monkeypatch.setattr(evidenceverify, "create_run", fail_run_record)

    failed = ej.start_run(str(root), ["test-vm"])

    assert failed.get("ok") is False, failed
    assert retained.get("handle") is not None
    assert retained["handle"] in closed_handles, (
        "barriered cleanup did not close the retained root handle")
    assert retained["context"]._bound_handle is None, (
        "barriered cleanup retained a closed handle reference")
    assert fsidentity.has_root_barrier(cfg, root), (
        "closing the handle must not remove the durable admission barrier")


def test_existing_root_unprovable_child_cleanup_leaves_admission_barrier(
        tmp_path, monkeypatch):
    """An existing caller root stays blocked if child cleanup is unprovable."""
    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "caller-owned-cleanup-barrier-root"
    root.mkdir()

    def fail_child_cleanup(*args, **kwargs):
        raise fsidentity.IdentityError("injected unprovable child cleanup")

    def fail_run_record(*args, **kwargs):
        raise OSError("injected failure after frames creation")

    monkeypatch.setattr(fsidentity, "_remove_bound_empty_child",
                        fail_child_cleanup)
    monkeypatch.setattr(evidenceverify, "create_run", fail_run_record)

    failed = ej.start_run(str(root), ["test-vm"])

    assert failed.get("ok") is False, failed
    assert fsidentity.has_root_barrier(cfg, root), (
        "unprovable cleanup on an existing root must leave a durable barrier")
    retried = ej.start_run(str(root), ["test-vm"])
    assert retried.get("ok") is False, retried
    assert "barrier" in retried.get("error", "").lower(), retried


def test_existing_root_failed_start_preserves_root_and_blocks_or_retries(
        tmp_path, monkeypatch):
    """A failed caller-root start either cleans safely or leaves a barrier."""
    from hyperv_mcp import evidenceverify

    cfg = _journal_cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "caller-owned-empty-root"
    root.mkdir()
    original_identity = fsidentity.root_identity(root)
    real_mkdir = ej.Path.mkdir
    real_create = evidenceverify.create_run
    fail_once = {"enabled": True}
    frames = root / "frames"

    def create_then_fail(*args, **kwargs):
        result = real_create(*args, **kwargs)
        if fail_once["enabled"]:
            fail_once["enabled"] = False
            raise OSError("injected failure after durable run record")
        return result

    monkeypatch.setattr(evidenceverify, "create_run", create_then_fail)
    frames_mkdir_calls: list[Path] = []
    frames_mkdir_handles: list[int | None] = []
    real_mkdir = Path.mkdir

    def record_frames_mkdir(path, *args, **kwargs):
        actual_path = Path(path)
        if actual_path.name == "frames":
            frames_mkdir_calls.append(actual_path)
            lease = fsidentity._ACTIVE_LEASE.get()
            frames_mkdir_handles.append(
                lease.handle if lease is not None else None)
        return real_mkdir(path, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", record_frames_mkdir)
    failed = ej.start_run(str(root), ["test-vm"])
    assert failed.get("ok") is False, failed
    assert len(frames_mkdir_calls) == 1, (
        "the test must attempt to create frames exactly once")
    if os.name == "posix":
        assert frames_mkdir_handles[0] is not None
        assert frames_mkdir_calls[0] == (
            Path(f"/proc/self/fd/{frames_mkdir_handles[0]}") / "frames")
    elif os.name == "nt":
        assert frames_mkdir_calls[0] == frames
    else:
        pytest.skip(f"child cleanup semantics are not defined for os.name={os.name!r}")
    failed_doc = next(doc for doc in evidenceverify._run_docs(cfg)
                      if Path(doc.get("run_dir", "")) == root)
    assert fsidentity.root_identity(root) == original_identity
    if os.name == "posix":
        assert frames.exists(), (
            "POSIX cleanup must preserve the unprovable child rather than unlink it")
        assert fsidentity.has_root_barrier(cfg, root), (
            "preserving the unprovable child must install an admission barrier")
        blocked = ej.start_run(str(root), ["test-vm"])
        assert blocked.get("ok") is False, blocked
        assert "barrier" in blocked.get("error", "").lower(), blocked
        return
    if os.name != "nt":
        pytest.skip(f"child cleanup semantics are not defined for os.name={os.name!r}")

    assert not frames.exists(), "Windows cleanup must remove its bound child"
    if fsidentity.has_root_barrier(cfg, root):
        blocked = ej.start_run(str(root), ["test-vm"])
        assert blocked.get("ok") is False, blocked
        assert "barrier" in blocked.get("error", "").lower(), blocked
        return

    assert failed_doc["run_id"] in fsidentity.find_aborted_run_dirs(cfg), (
        "failed existing-root attempt was not marked aborted")
    assert evidenceverify.find_run_by_dir(cfg, root) is None

    monkeypatch.undo()
    monkeypatch.setattr(
        vmident, "resolve",
        lambda cfg, vm_name="", vm_id="": SimpleNamespace(
            id=vm_id or "00000000-0000-0000-0000-000000000001"))
    _install(cfg)
    retried = ej.start_run(str(root), ["test-vm"])
    assert retried.get("ok") is True, retried
    assert evidenceverify.find_run_by_dir(cfg, root).get("run_id") == retried["run_id"]
    assert fsidentity.root_identity(root) == original_identity


def test_mkdir_failure_rollback_releases_root(tmp_path, monkeypatch):
    cfg = _journal_cfg(tmp_path)
    _install(cfg)

    root = tmp_path / "mkdir-fail-root"
    canon = _canonical_root(cfg, root)

    # Path.mkdir raises ONLY for the run root itself; every other path
    # delegates to the real mkdir (monkeypatch restores the class attribute
    # afterwards).
    orig_mkdir = ej.Path.mkdir

    def _mkdir_fails_only_for_run_root(self, *args, **kwargs):
        if str(self) == str(canon):
            raise OSError("simulated run-dir creation failure")
        return orig_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(ej.Path, "mkdir", _mkdir_fails_only_for_run_root)

    refused = ej.start_run(str(root), ["test-vm"])
    assert refused.get("ok") is False, refused
    assert refused.get("error_class") == "invalid", refused
    assert "cannot create run dir" in refused.get("error", ""), refused

    # The post-admission mkdir failure rolled the registry entry back: no
    # entry for this agent may still claim the root.
    with ej._RUNS_LOCK:
        leftover = [r for r in ej._RUNS.values()
                    if str(r.run_dir) == str(canon)]
        assert not leftover, (
            "the mkdir-failure rollback must release the root from the "
            f"registry; leftover entries: {leftover!r}")

    monkeypatch.undo()
    monkeypatch.setattr(
        vmident, "resolve",
        lambda cfg, vm_name="", vm_id="": SimpleNamespace(
            id=vm_id or "00000000-0000-0000-0000-000000000001"))
    again = ej.start_run(str(root), ["test-vm"])
    assert again.get("ok") is True, (
        "after the rollback released the root, a retry on the SAME root "
        f"(mkdir now succeeding) must be admitted - the rollback must not "
        f"leave the root stuck as claimed; got: {again!r}")
