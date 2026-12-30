"""Guard tests added by the #159 fix for defects the frozen checks do not
isolate (implementation-review findings 1-4).

Not part of the frozen acceptance set: these are regression guards for the
verifier's own trust boundaries, written after the review that found them.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from hyperv_mcp import evidencejournal as ej
from hyperv_mcp import evidenceverify, fsidentity, vmident
from hyperv_mcp.config import Config


def _cfg(tmp_path) -> Config:
    return Config(unrestricted=True, host_write_roots=[str(tmp_path)],
                  state_db_path=str(tmp_path / "state.db"))


@pytest.fixture(autouse=True)
def _stub_vm_resolution(monkeypatch):
    monkeypatch.setattr(
        vmident, "resolve",
        lambda cfg, vm_name="", vm_id="": SimpleNamespace(
            id=vm_id or "00000000-0000-0000-0000-000000000001"))


def _identity_run(cfg, tmp_path, run_id):
    root = tmp_path / (run_id + "-root")
    root.mkdir()
    evidenceverify.create_run(
        cfg, run_id=run_id, run_dir=root, owner=None, vms=[], video=False,
        nonce="close-claim-test", identity=evidenceverify.root_identity(root))


@pytest.fixture(autouse=True)
def _seams_and_registry():
    saved = (ej._get_config, ej._is_mutating, ej._screenshot)
    yield
    ej._get_config, ej._is_mutating, ej._screenshot = saved
    with ej._RUNS_LOCK:
        ej._RUNS.clear()


def _install(cfg: Config) -> None:
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=lambda *a, **k: {})


def _seal_run(tmp_path, name="guard-run"):
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / name
    started = ej.start_run(str(run_dir), ["vm1"])
    assert started.get("ok") is True, started
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    assert tok is not None
    ej.arm(tok)
    ej.finish(tok, {"ok": True})
    stopped = ej.stop_run(started["run_id"])
    assert stopped.get("ok") is True, stopped
    return cfg, run_dir, started["run_id"], stopped


def _edit_seal(cfg, run_id, mutate) -> None:
    path = evidenceverify.seal_paths(cfg, run_id)[-1]
    doc = json.loads(path.read_text(encoding="utf-8"))
    mutate(doc)
    path.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")


def test_verify_rejects_committed_reference_tamper(tmp_path):
    """A committed seal whose event ids or policy were edited must not verify."""
    cfg, run_dir, run_id, stopped = _seal_run(tmp_path)

    def _tamper(doc):
        doc["event_ids"] = list(doc["event_ids"]) + ["evt-999999-deadbeef"]
        doc["policy_version"] = "999"

    _edit_seal(cfg, run_id, _tamper)
    out = ej.verify_run(str(run_dir))
    assert out.get("verified") is not True, out
    joined = " ".join(out.get("reasons") or []).lower()
    assert "event" in joined and "policy" in joined, out
    assert stopped.get("manifest_digest")


def test_verify_rejects_malformed_outcome_record(tmp_path):
    """A corrupt verifier record is a rejection, never a silent drop."""
    cfg, run_dir, run_id, _stopped = _seal_run(tmp_path, "malformed-run")
    outcomes = sorted((evidenceverify._run_dir(cfg, run_id) / "outcome").glob("*.json"))
    assert outcomes
    outcomes[0].write_text("{not json", encoding="utf-8")
    out = ej.verify_run(str(run_dir))
    assert out.get("verified") is not True, out
    assert any("malformed" in r.lower() for r in out.get("reasons") or []), out


def test_video_artifacts_stay_bound_during_root_replacement_race(
        tmp_path, monkeypatch):
    """Marker and ffmpeg output cannot land in a replacement root."""
    import shutil

    cfg = _cfg(tmp_path)
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=lambda *a, **k: {})
    root = tmp_path / "video-replacement-root"
    started = ej.start_run(str(root), ["vm1"], video=True, agent="video-test")
    assert started.get("ok") is True, started
    run = ej._RUNS[started["run_id"]]
    frame = run.frames_dir / "one.png"
    frame.write_bytes(b"frame-bytes")
    run.frames.append((1, "pre", "hyperv_console_press_key", frame))
    monkeypatch.setattr(shutil, "which", lambda command: "ffmpeg")
    moved = tmp_path / "original-video-root"
    replacement_installed = {"value": False}

    class FakeProcess:
        returncode = 0

        def wait(self, timeout=None):
            return 0

    def fake_popen(argv, **kwargs):
        # CreateProcess resolves cwd before the child starts. Keep that object
        # binding if a test actor renames the root after process creation.
        process_cwd = Path(kwargs.get("cwd", root))
        try:
            root.rename(moved)
            root.mkdir()
            (root / "frames").mkdir()
            replacement_installed["value"] = True
        except OSError:
            pass
        output = Path(argv[-1])
        if not output.is_absolute():
            output = (moved if replacement_installed["value"] else process_cwd) / output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"video-bytes")
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    try:
        ej._maybe_video(run)
    except fsidentity.IdentityError:
        pass

    artifact_root = moved if replacement_installed["value"] else root
    assert (artifact_root / "markers.json").is_file()
    assert (artifact_root / "evidence.mp4").read_bytes() == b"video-bytes"
    if replacement_installed["value"]:
        assert not (root / "markers.json").exists()
        assert not (root / "evidence.mp4").exists()


def test_posix_video_uses_retained_root_paths_for_each_input(
        tmp_path, monkeypatch):
    """The ffmpeg argv uses the lease-bound frame path exactly once."""
    if os.name != "posix":
        pytest.skip("handle-relative ffmpeg input paths are POSIX-only")
    import shutil

    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "posix-video-bound-input"
    started = ej.start_run(str(root), ["vm1"], video=True)
    assert started.get("ok") is True, started
    run = ej._RUNS[started["run_id"]]
    frame = run.frames_dir / "one.png"
    frame.write_bytes(b"frame-bytes")
    run.frames.append((1, "pre", "hyperv_console_press_key", frame))
    monkeypatch.setattr(shutil, "which", lambda command: "ffmpeg")
    observed = {}
    lease_handle = None

    class FakeProcess:
        returncode = 1

        def wait(self, timeout=None):
            return 1

    def fake_popen(argv, **kwargs):
        observed["argv"] = list(argv)
        observed["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    with fsidentity.acquire_identity(cfg, root, run.root_identity) as lease:
        lease_handle = lease.handle
        result = ej._maybe_video(run)

    argv = observed["argv"]
    frame_args = [argv[index + 1] for index, arg in enumerate(argv[:-1])
                  if arg == "-i"]
    assert result == {"video": None, "note": "ffmpeg exited 1"}
    assert frame_args == [str(Path(f"/proc/self/fd/{lease_handle}")
                              / Path("frames/one.png"))]
    assert observed["kwargs"].get("pass_fds", (None,))[0] == lease_handle


def test_video_finalization_normalizes_screenshot_saved_path(
        tmp_path, monkeypatch):
    """Captured frame metadata must not persist its lease-bound I/O path."""
    import shutil

    cfg = _cfg(tmp_path)
    root = tmp_path / "screenshot-video-normalized-root"
    captured_saved_paths = []
    frame_hash = "a" * 64

    def capture(_cfg, *, save_path, **_kwargs):
        # Write and report the same lease-bound I/O path that
        # console.screenshot returns on this platform.
        Path(save_path).write_bytes(b"frame-bytes")
        saved_path = save_path
        captured_saved_paths.append(saved_path)
        return {"frame_hash": frame_hash, "saved_path": saved_path}

    ej.install(get_config=lambda: cfg, is_mutating=lambda _name: True,
               screenshot=capture)
    started = ej.start_run(str(root), ["vm1"], video=True)
    assert started.get("ok") is True, started
    run = ej._RUNS[started["run_id"]]
    token = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    assert token is not None
    ej.arm(token)
    ej.finish(token, {"ok": True})

    monkeypatch.setattr(shutil, "which", lambda _command: "ffmpeg")
    observed = {}

    class FakeProcess:
        returncode = 0

        def wait(self, timeout=None):
            return 0

    def fake_popen(argv, **kwargs):
        observed["argv"] = list(argv)
        observed["kwargs"] = kwargs
        output = Path(argv[-1])
        if not output.is_absolute():
            output = Path(kwargs["cwd"]) / output
        output.write_bytes(b"video-bytes")
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    stopped = ej.stop_run(started["run_id"])

    assert stopped.get("ok") is True, stopped
    assert stopped.get("video")
    assert Path(stopped["video"]).read_bytes() == b"video-bytes"
    assert len(captured_saved_paths) == 2
    expected_frame_paths = [
        f"frames/000000-{token.call_id}-pre.png",
        f"frames/000001-{token.call_id}-post.png",
    ]
    assert [token.pre_frame_path, token.post_frame_path] == expected_frame_paths
    assert [path for _seq, _role, _tool, path in run.frames] == [
        Path(path) for path in expected_frame_paths]
    frame_args = [observed["argv"][index + 1]
                  for index, arg in enumerate(observed["argv"][:-1])
                  if arg == "-i"]
    if os.name == "posix":
        lease_handle = observed["kwargs"]["pass_fds"][0]
        expected_frame_args = [
            str(Path(f"/proc/self/fd/{lease_handle}") / Path(path))
            for path in expected_frame_paths]
    else:
        expected_frame_args = [str(Path(path)) for path in expected_frame_paths]
    assert frame_args == expected_frame_args



def test_posix_video_popen_oserror_returns_invocation_failure(tmp_path, monkeypatch):
    """A failed ffmpeg launch closes the duplicated output fd only once."""
    if os.name != "posix":
        pytest.skip("POSIX descriptor cleanup is exercised on a live fd")
    import shutil

    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "posix-video-popen-error"
    started = ej.start_run(str(root), ["vm1"], video=True)
    assert started.get("ok") is True, started
    run = ej._RUNS[started["run_id"]]
    frame = run.frames_dir / "one.png"
    frame.write_bytes(b"frame-bytes")
    run.frames.append((1, "pre", "hyperv_console_press_key", frame))
    monkeypatch.setattr(shutil, "which", lambda command: "ffmpeg")

    def fail_popen(*args, **kwargs):
        raise OSError("injected Popen failure")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    with fsidentity.acquire_identity(cfg, root, run.root_identity):
        result = ej._maybe_video(run)
    assert result == {"video": None, "note": "ffmpeg invocation failed"}


def test_recovery_waiter_does_not_hold_lease_needed_by_first_finalizer(
        tmp_path, monkeypatch):
    """A recovery waiter releases the root lease while the winner publishes."""
    cfg = _cfg(tmp_path)
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=lambda *a, **k: {})
    run_dir = tmp_path / "recovery-waiter-root"
    started = ej.start_run(str(run_dir), ["vm1"], agent="recovery-test")
    assert started.get("ok") is True, started
    run_id = started["run_id"]
    token = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"},
                     agent="recovery-test")
    assert token is not None
    ej.arm(token)
    ej.finish(token, {"ok": True})
    ej.reset_for_tests()
    doc = evidenceverify.find_run(cfg, run_id)
    assert doc is not None

    winner_token = "a" * 32
    assert evidenceverify.take_close_claim_leased(cfg, run_id, winner_token)
    monkeypatch.setattr(evidenceverify, "take_close_claim_leased",
                        lambda *args, **kwargs: False)
    waiter_entered = threading.Event()
    allow_waiter = threading.Event()
    winner_entered_seal = threading.Event()
    real_wait = evidenceverify.wait_for_final_leased
    real_seal = ej._seal_and_publish

    def blocked_wait(*args, **kwargs):
        waiter_entered.set()
        assert allow_waiter.wait(5), "test did not release recovery waiter"
        return real_wait(*args, **kwargs)

    def observe_seal(*args, **kwargs):
        winner_entered_seal.set()
        return real_seal(*args, **kwargs)

    monkeypatch.setattr(evidenceverify, "wait_for_final_leased", blocked_wait)
    monkeypatch.setattr(ej, "_seal_and_publish", observe_seal)
    results: dict[str, dict] = {}

    def recover_waiter():
        try:
            results["waiter"] = ej._recover_pending(cfg, doc, None)
        except BaseException as exc:
            results["waiter"] = {"raised": repr(exc)}

    def recover_winner():
        try:
            results["winner"] = ej._recover_pending_claimed(
                cfg, doc, None, run_id, run_dir, winner_token)
        except BaseException as exc:
            results["winner"] = {"raised": repr(exc)}

    waiter = threading.Thread(target=recover_waiter, daemon=True)
    winner = threading.Thread(target=recover_winner, daemon=True)
    waiter.start()
    assert waiter_entered.wait(2), "second recovery caller did not reach wait"
    winner.start()
    try:
        assert winner_entered_seal.wait(2), (
            "the active waiter held the root lease and blocked the finalizer")
        winner.join(5)
        assert not winner.is_alive(), "first recovery finalizer did not complete"
    finally:
        allow_waiter.set()
        waiter.join(5)
        evidenceverify.release_close_claim(cfg, run_id, winner_token)
    assert not waiter.is_alive(), "recovery waiter did not complete"
    assert results.get("winner", {}).get("ok") is True, results
    assert results.get("waiter", {}).get("manifest_digest") == results[
        "winner"].get("manifest_digest"), results
    assert evidenceverify.read_final(cfg, run_id) == results["winner"]


def test_verify_rejects_non_utf8_journal_without_raising(tmp_path):
    """An undecodable journal returns a verdict; it never raises."""
    _cfg, run_dir, _run_id, _stopped = _seal_run(tmp_path, "non-utf8-run")
    with open(run_dir / "journal.jsonl", "ab") as fh:
        fh.write(b"\xff\xfe\x00broken\n")
    out = ej.verify_run(str(run_dir))
    assert out.get("verified") is not True, out
    assert out.get("reasons"), out


def test_fresh_process_finalizer_recovers_staged_seal(tmp_path, monkeypatch):
    """After a restart, a pending candidate is re-verified and committed once."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "recover-run"
    started = ej.start_run(str(run_dir), ["vm1"])
    run_id = started["run_id"]
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok)
    ej.finish(tok, {"ok": True})

    real_commit = evidenceverify.commit_seal
    boom = {"once": True}

    def _crash(*a, **k):
        if boom["once"]:
            boom["once"] = False
            raise OSError("simulated crash before commit")
        return real_commit(*a, **k)

    monkeypatch.setattr(evidenceverify, "commit_seal", _crash)
    first = ej.stop_run(run_id)
    assert first.get("ok") is not True, first
    assert evidenceverify.read_seal(cfg, run_id) is None

    # Restart: the in-memory registry is gone, the durable records remain.
    ej.reset_for_tests()
    monkeypatch.setattr(evidenceverify, "commit_seal", real_commit)
    recovered = ej.stop_run(run_id)
    assert recovered.get("ok") is True, recovered
    assert recovered.get("manifest_digest"), recovered
    assert len(evidenceverify.seal_paths(cfg, run_id)) == 1
    assert (run_dir / "manifest.json").is_file()
    again = ej.stop_run(run_id)
    assert again.get("manifest_digest") == recovered.get("manifest_digest")


def test_second_fresh_process_close_waits_for_active_finalizer(tmp_path, monkeypatch):
    """A recovery close during sealing returns a result, not raw contention."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "second-recovery-close-root"
    started = ej.start_run(str(root), ["vm1"])
    assert started.get("ok") is True, started
    token = ej.begin("hyperv_console_press_key",
                     {"vm_name": "vm1", "key": "enter"})
    assert token is not None
    ej.arm(token)
    ej.finish(token, {"ok": True})
    ej.reset_for_tests()

    entered_seal = threading.Event()
    release_seal = threading.Event()
    real_seal = ej._seal_and_publish

    def blocked_seal(*args, **kwargs):
        entered_seal.set()
        assert release_seal.wait(5), "test did not release first finalizer"
        return real_seal(*args, **kwargs)

    monkeypatch.setattr(ej, "_seal_and_publish", blocked_seal)
    results = {}

    def close(label):
        try:
            results[label] = ej.stop_run(started["run_id"])
        except BaseException as exc:
            results[label] = {"raised": repr(exc)}

    first = threading.Thread(target=close, args=("first",), daemon=True)
    second = threading.Thread(target=close, args=("second",), daemon=True)
    first.start()
    assert entered_seal.wait(2), "first recovery finalizer did not start sealing"
    second.start()
    try:
        time.sleep(0.05)
        assert second.is_alive(), "second close did not wait for the lease"
    finally:
        release_seal.set()
    first.join(5)
    second.join(5)
    assert not first.is_alive() and not second.is_alive()
    assert results["first"].get("ok") is True, results
    assert results["second"].get("manifest_digest") == results["first"].get(
        "manifest_digest"), results


def test_posix_cap_refusal_barrier_can_be_recovered(tmp_path):
    """A cap-refused root has the aborted record required by offline recovery."""
    if os.name != "posix":
        pytest.skip("POSIX barrier recovery contract")
    cfg = _cfg(tmp_path)
    _install(cfg)
    for index in range(ej._MAX_OPEN_RUNS):
        root = tmp_path / f"cap-barrier-{index}"
        started = ej.start_run(str(root), ["vm1"])
        assert started.get("ok") is True, started
    refused_root = tmp_path / "cap-refused-new-root"
    refused = ej.start_run(str(refused_root), ["vm1"])
    assert refused.get("ok") is False, refused
    assert fsidentity.has_root_barrier(cfg, refused_root)
    barrier = next(
        json.loads(path.read_text(encoding="utf-8"))
        for path in (evidenceverify.verifier_root(cfg) / "transitions").glob("*.json")
        if (doc := json.loads(path.read_text(encoding="utf-8")))
        and doc.get("phase") == "barrier"
        and doc.get("root") == str(refused_root))
    assert barrier["run_id"] in fsidentity.find_aborted_run_dirs(cfg)
    parked = refused_root.with_name("parked-cap-refused-root")
    refused_root.rename(parked)
    fsidentity.recover_parked_root(
        cfg, refused_root, parked, barrier["transition_id"])
    assert not fsidentity.has_root_barrier(cfg, refused_root)


def test_incomplete_closes_do_not_exhaust_the_open_run_cap(tmp_path):
    """A failed close must not keep counting against _MAX_OPEN_RUNS forever."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    for index in range(ej._MAX_OPEN_RUNS):
        run_dir = tmp_path / f"cap-{index}"
        started = ej.start_run(str(run_dir), ["vm1"])
        assert started.get("ok") is True, started
        tok = ej.begin("hyperv_console_press_key",
                       {"vm_name": "vm1", "key": "enter"})
        assert tok is not None
        with ej._RUNS_LOCK:
            run = ej._RUNS[started["run_id"]]
        run.journal_path.unlink(missing_ok=True)
        run.journal_path.mkdir()
        ej.finish(tok, {"ok": True})
        out = ej.stop_run(started["run_id"])
        assert out.get("ok") is not True, out
    assert not ej._RUNS, f"failed closes leaked registry entries: {list(ej._RUNS)}"
    again = ej.start_run(str(tmp_path / "cap-after"), ["vm1"])
    assert again.get("ok") is True, again


def test_verify_authorization_is_owner_scoped_and_cli_is_admin(tmp_path):
    """A foreign caller is refused before artifact reads; the CLI authority wins."""
    cfg = _cfg(tmp_path)
    cfg = Config(unrestricted=False, host_write_roots=[str(tmp_path)],
                 state_db_path=str(tmp_path / "state.db"))
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=lambda *a, **k: {})
    run_dir = tmp_path / "owned-run"
    started = ej.start_run(str(run_dir), ["vm1"], agent="local-cli")
    assert started.get("ok") is True, started
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"},
                   agent="local-cli")
    ej.arm(tok)
    ej.finish(tok, {"ok": True})
    stopped = ej.stop_run(started["run_id"], agent="local-cli")
    assert stopped.get("ok") is True, stopped

    foreign = ej.verify_run(str(run_dir))
    assert foreign.get("verified") is not True, foreign
    assert any("owner" in r.lower() for r in foreign.get("reasons") or []), foreign
    cli = ej.verify_run(str(run_dir), admin=True)
    assert cli.get("verified") is True, cli


def test_reservation_refusal_prevents_body_through_real_guard(tmp_path, monkeypatch):
    """AC1's refusal half on the real MCP guard: no body, no journal line."""
    from test_159b_evidence_durability import _boot, _call, _stub_ps

    from hyperv_mcp import console

    mod = _boot(tmp_path)
    _stub_ps(monkeypatch)
    mcp = mod.get_mcp()
    run_dir = tmp_path / "refusal-run"
    start = _call(mcp, "hyperv_evidence_run_start",
                  {"run_dir": str(run_dir), "vms": ["vm1"]})
    assert start.get("ok") is True, start

    def _fail(*a, **k):
        raise OSError("injected reservation failure")

    # Patch the module object the journal actually calls, not a fresh import.
    monkeypatch.setattr(ej.evidenceverify, "reserve_event", _fail)
    body_calls: list[str] = []
    real_press = console.press_key

    def _counting(*a, **k):
        body_calls.append("press_key")
        return real_press(*a, **k)

    monkeypatch.setattr(console, "press_key", _counting)
    out = _call(mcp, "hyperv_console_press_key",
                {"vm_name": "vm1", "key": "enter"})
    assert out.get("error_class") == "evidence_admission_refused", out
    assert body_calls == [], f"the body ran despite the refusal: {body_calls}"
    assert not (run_dir / "journal.jsonl").exists(), (
        "a refused reservation must not write a journal line")
    stopped = _call(mcp, "hyperv_evidence_run_stop",
                    {"run_id": start["run_id"]})
    assert stopped.get("ok") is True, stopped


def test_cli_verifies_agent_owned_run_in_restricted_mode(tmp_path):
    """The real --verify-evidence entry point works for a named owner under a
    restricted configuration (the CLI is the local filesystem authority)."""
    cfg = Config(unrestricted=False, host_write_roots=[str(tmp_path)],
                 state_db_path=str(tmp_path / "state.db"))
    ej.install(get_config=lambda: cfg, is_mutating=lambda name: True,
               screenshot=lambda *a, **k: {})
    run_dir = tmp_path / "cli-owned-run"
    started = ej.start_run(str(run_dir), ["vm1"], agent="local-cli")
    assert started.get("ok") is True, started
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"},
                   agent="local-cli")
    ej.arm(tok)
    ej.finish(tok, {"ok": True})
    stopped = ej.stop_run(started["run_id"], agent="local-cli")
    assert stopped.get("ok") is True, stopped

    sub_temp = tmp_path / "sub-temp"
    sub_temp.mkdir()
    repo_root = Path(__file__).resolve().parents[2]
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in ("HYPERV_MCP_CONFIG", "PYTHONPATH")}
    env.update({
        "PYTHONPATH": str(repo_root / "src"),
        "HYPERV_MCP_STATE_DB": str(tmp_path / "state.db"),
        "LOCALAPPDATA": str(tmp_path),
        "TEMP": str(sub_temp),
        "TMP": str(sub_temp),
    })
    proc = subprocess.run(
        [sys.executable, "-m", "hyperv_mcp.server",
         "--verify-evidence", str(run_dir)],
        env=env, capture_output=True, text=True, timeout=90,
        cwd=str(repo_root))
    assert proc.returncode == 0, (
        "the restricted-mode CLI must verify an agent-owned run; "
        f"exit={proc.returncode} stderr={proc.stderr[-400:]!r} "
        f"stdout={proc.stdout[-400:]!r}")
    doc = json.loads(proc.stdout)
    assert doc.get("verified") is True, doc


# ---- post-publication review guards (PR #188, F-001..F-010) ----------------

def test_stop_refuses_a_path_like_run_id(tmp_path):
    """F-001: a run id is an id, never a path component or a directory."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "run.json").write_text(
        json.dumps({"run_id": "x", "run_dir": str(victim)}), encoding="utf-8")
    with pytest.raises(ValueError):
        evidenceverify._run_dir(cfg, str(victim))
    with pytest.raises(ValueError):
        evidenceverify._run_dir(cfg, "..\\victim")
    for bad in (str(victim), "..\\victim", "../victim", "A" * 32, "0" * 31):
        out = ej.stop_run(bad)
        assert out.get("error_class") == "invalid", (bad, out)
    assert not (victim / "manifest.json").exists(), (
        "a path-like run id reached the victim directory")


def test_outcome_witness_precedes_inflight_release_and_is_repaired(
        tmp_path, monkeypatch):
    """F-002: the drain can never observe a released slot without the outcome
    record, and a transient write failure is repaired (and disclosed)."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "repair-run"
    started = ej.start_run(str(run_dir), ["vm1"])
    run_id = started["run_id"]
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok)
    real = evidenceverify.mark_outcome
    observed: dict = {}

    def _fail_once(*args, **kwargs):
        observed["inflight"] = ej._RUNS[run_id].inflight
        raise OSError("injected outcome write failure")

    monkeypatch.setattr(evidenceverify, "mark_outcome", _fail_once)
    ej.finish(tok, {"ok": True})
    monkeypatch.setattr(evidenceverify, "mark_outcome", real)
    assert observed.get("inflight") == 1, (
        "the inflight slot was released before the outcome witness existed")
    stopped = ej.stop_run(run_id)
    assert stopped.get("ok") is True, stopped
    assert stopped.get("repaired_events") == 1, stopped
    out = ej.verify_run(str(run_dir))
    assert out.get("verified") is True, out


def test_sealed_recovery_does_not_attest_a_tampered_bundle(tmp_path):
    """F-003: with the seal present and the final result deleted, a post-seal
    journal edit must not be answered with verified=True."""
    cfg, run_dir, run_id, _stopped = _seal_run(tmp_path, "tamper-seal-run")
    final_path = evidenceverify._run_dir(cfg, run_id) / "final.json"
    assert final_path.is_file()
    final_path.unlink()
    with open(run_dir / "journal.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"seq": 0, "run_id": run_id,
                             "event_id": "evt-999999-deadbeef"}) + "\n")
    out = ej.stop_run(run_id)
    assert out.get("ok") is not True, out
    assert out.get("error_class") == "evidence_incomplete", out
    assert not final_path.exists(), (
        "an unverified recovery must not write a final result")
    assert ej.verify_run(str(run_dir)).get("verified") is not True


def test_close_claim_is_an_exclusive_os_lock(tmp_path):
    """F-004: one finalizer per run, enforced by the OS lock, not a
    read-then-replace of a heartbeat file."""
    cfg = _cfg(tmp_path)
    run_id = "a" * 32
    _identity_run(cfg, tmp_path, run_id)
    assert evidenceverify.take_close_claim(cfg, run_id, "token-1") is True
    assert evidenceverify.take_close_claim(cfg, run_id, "token-2") is False
    evidenceverify.release_close_claim(cfg, run_id, "token-1")
    assert evidenceverify.take_close_claim(cfg, run_id, "token-2") is True
    evidenceverify.release_close_claim(cfg, run_id, "token-2")


def test_event_reasons_bind_identity_and_content(tmp_path, monkeypatch):
    """F-005: the witnesses compare tool, sequence, VM identity and the full
    line content, not just the outcome word."""
    # Wait for stop without periodic close.claim replacements racing the
    # verifier's stat/open pair. Keep the real lock and both token checks.
    monkeypatch.setattr(evidenceverify, "CLAIM_HEARTBEAT_S", None)
    cfg, run_dir, run_id, _stopped = _seal_run(tmp_path, "witness-run")
    lines = evidenceverify.journal_lines(run_dir)
    assert len(lines) == 1
    line = lines[0]
    assert evidenceverify.event_reasons(cfg, run_id, [line]) == []

    def reasons(**changes):
        changed = dict(line)
        changed.update(changes)
        return evidenceverify.event_reasons(cfg, run_id, [changed])

    assert any("content digest" in r for r in reasons(result={"ok": False}))
    assert any("tool fact" in r for r in reasons(tool="hyperv_vm_remove"))
    assert any("sequence fact" in r for r in reasons(event_seq=9999))
    assert any("vm identity" in r for r in reasons(vm_ids=["guid-other"]))


def test_scan_does_not_follow_links_and_caps_depth(tmp_path):
    """F-006: the derivation never walks a reparse point and refuses a
    pathologically deep tree instead of recursing without a bound."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("not this run's bytes", encoding="utf-8")
    run_dir = tmp_path / "scan-run"
    run_dir.mkdir()
    (run_dir / "own.txt").write_text("own", encoding="utf-8")
    link = run_dir / "link"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(outside)],
            capture_output=True, text=True)
        if proc.returncode != 0:
            pytest.skip("this host cannot create a directory link")
    entries = evidenceverify.scan_run_dir(run_dir)
    assert "own.txt" in entries
    assert not any(k.startswith("link/") for k in entries), entries

    deep = tmp_path / "d"
    current = deep
    for _ in range(evidenceverify.SCAN_MAX_DEPTH + 2):
        current = current / "d"
        current.mkdir(parents=True, exist_ok=True)
    with pytest.raises(evidenceverify.Incomplete):
        evidenceverify.scan_run_dir(deep)


def test_deeply_nested_journal_is_a_verdict_not_a_crash(tmp_path):
    """F-006: pathological nesting becomes an incomplete verdict, never a
    raised RecursionError."""
    run_dir = tmp_path / "nested-run"
    run_dir.mkdir()
    (run_dir / "journal.jsonl").write_text(
        "[" * 200000 + "]" * 200000 + "\n", encoding="utf-8")
    with pytest.raises(evidenceverify.Incomplete):
        evidenceverify.journal_lines(run_dir)


def test_close_refuses_malformed_verifier_record(tmp_path):
    """F-008: a seal must never be committed for a bundle the reader rejects."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "bad-record-run"
    started = ej.start_run(str(run_dir), ["vm1"])
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok)
    ej.finish(tok, {"ok": True})
    admission = sorted(
        (evidenceverify._run_dir(cfg, started["run_id"]) / "admission").glob("*.json"))
    assert admission
    admission[0].write_text("{not json", encoding="utf-8")
    out = ej.stop_run(started["run_id"])
    assert out.get("ok") is not True, out
    assert evidenceverify.read_seal(cfg, started["run_id"]) is None


def test_temp_residue_does_not_wedge_a_sealed_run(tmp_path):
    """F-009/R4: reserved temp residue is excluded from attestation and
    disclosed, never deleted, so a sealed run stays recoverable and no
    evidence can be destroyed by name."""
    cfg, run_dir, run_id, stopped = _seal_run(tmp_path, "temp-run")
    (evidenceverify._run_dir(cfg, run_id) / "final.json").unlink()
    residue = run_dir / ".verifier-tmp.manifest.json.1234.deadbeef.tmp"
    residue.write_text("partial", encoding="utf-8")
    out = ej.stop_run(run_id)
    assert out.get("ok") is True, out
    assert out.get("manifest_digest") == stopped.get("manifest_digest"), out
    assert out.get("ignored_verifier_residue") == [residue.name], out
    assert residue.exists(), "the verifier must never delete by name"


def test_append_failure_is_recorded_in_the_verifier_store(tmp_path):
    """F-010 (C8 discrimination): the failure witness lives in the verifier
    store, not only in the audit log the frozen scan could match."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "append-fail-run"
    started = ej.start_run(str(run_dir), ["vm1"])
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok)
    (run_dir / "journal.jsonl").mkdir()
    ej.finish(tok, {"ok": True})
    failures = evidenceverify.failures(cfg, started["run_id"])
    assert failures, "the append failure must be recorded in the verifier store"
    out = ej.stop_run(started["run_id"])
    assert out.get("ok") is not True, out


def test_verifier_store_inside_run_dir_is_refused(tmp_path, monkeypatch):
    """F-007: the independent store may never live inside the witnessed run."""
    monkeypatch.setenv("HYPERV_MCP_STATE_DB",
                       str(tmp_path / "run-a" / "state.db"))
    cfg = Config(unrestricted=True, host_write_roots=[str(tmp_path)])
    _install(cfg)
    out = ej.start_run(str(tmp_path / "run-a"), ["vm1"])
    assert out.get("ok") is not True, out
    assert "verifier store" in str(out.get("error") or ""), out
    assert not (tmp_path / "run-a").exists(), (
        "the refused start must not create the run directory")


def test_verifier_store_overlap_is_disclosed(tmp_path):
    """F-007: a store under a host write root proceeds but is disclosed."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "warn-run"
    started = ej.start_run(str(run_dir), ["vm1"])
    assert started.get("ok") is True, started
    assert "verifier_store_warning" in started, started
    stopped = ej.stop_run(started["run_id"])
    assert stopped.get("ok") is True, stopped
    verdict = ej.verify_run(str(run_dir))
    assert verdict.get("verified") is True, verdict
    assert "verifier_store_warning" in verdict, verdict


def test_repair_requires_a_trusted_content_commitment(tmp_path, monkeypatch):
    """R1: a missing outcome is repaired only against the digest recorded at
    failure time, never from the untrusted journal line alone."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "no-repair-run"
    started = ej.start_run(str(run_dir), ["vm1"])
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok)

    def _fail(*args, **kwargs):
        raise OSError("injected outcome write failure")

    monkeypatch.setattr(evidenceverify, "mark_outcome", _fail)
    ej.finish(tok, {"ok": True})
    # Tamper with the line AFTER the failure was recorded in the store.
    journal = run_dir / "journal.jsonl"
    doc = json.loads(journal.read_text(encoding="utf-8").splitlines()[0])
    doc["result"] = {"ok": False}
    journal.write_text(json.dumps(doc) + "\n", encoding="utf-8")
    out = ej.stop_run(started["run_id"])
    assert out.get("ok") is not True, out
    assert out.get("error_class") == "evidence_incomplete", out


def test_reserved_temp_residue_is_ignored_never_deleted(tmp_path):
    """R4: only the reserved temp namespace is excluded; nothing is deleted."""
    run_dir = tmp_path / "cleanup-run"
    run_dir.mkdir()
    ordinary = run_dir / ".artifact.1.deadbeef.tmp"
    ordinary.write_text("real evidence", encoding="utf-8")
    residue = run_dir / ".verifier-tmp.manifest.json.1.deadbeef.tmp"
    residue.write_text("partial", encoding="utf-8")
    (run_dir / "own.txt").write_text("x", encoding="utf-8")
    entries = evidenceverify.scan_run_dir(run_dir)
    assert "own.txt" in entries
    assert ".artifact.1.deadbeef.tmp" in entries, (
        "a name outside the reserved namespace is ordinary evidence")
    assert not any("verifier-tmp" in k for k in entries)
    assert ordinary.exists() and residue.exists(), "the scan must never delete"
    assert evidenceverify.ignored_residue(run_dir)["names"] == [residue.name]


# ---- round-7/8 probe upgrades requested by the Stage B test engineer --------

def test_run_id_containment_is_enforced_behind_the_format(tmp_path, monkeypatch):
    """F-001: a well-formed id whose directory resolves outside is refused by
    containment alone (the format check accepts it)."""
    monkeypatch.setenv("HYPERV_MCP_STATE_DB", str(tmp_path / "state.db"))
    cfg = Config(unrestricted=True, host_write_roots=[str(tmp_path)])
    outside = tmp_path / "outside"
    outside.mkdir()
    runs = evidenceverify.verifier_root(cfg) / "runs"
    runs.mkdir(parents=True)
    run_id = "b" * 32
    link = runs / run_id
    try:
        os.symlink(outside, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(outside)],
            capture_output=True, text=True)
        if proc.returncode != 0:
            pytest.skip("this host cannot create a directory link")
    with pytest.raises(ValueError):
        evidenceverify._run_dir(cfg, run_id)


def test_cached_final_is_reverified_before_replay(tmp_path):
    """F-003: with final.json still present, a post-seal artifact is not
    answered with the cached verified result."""
    _cfg_sealed, run_dir, run_id, stopped = _seal_run(tmp_path, "cached-final")
    assert stopped.get("ok") is True, stopped
    (run_dir / "artifact.bin").write_bytes(b"post-seal bytes")
    out = ej.stop_run(run_id)
    assert out.get("ok") is not True, out


def test_close_claim_survives_a_stale_heartbeat(tmp_path):
    """F-004: a live lock holder is never displaced by a stale heartbeat or a
    dead pid - the old read-then-replace logic would have stolen it."""
    cfg = _cfg(tmp_path)
    run_id = "c" * 32
    _identity_run(cfg, tmp_path, run_id)
    assert evidenceverify.take_close_claim(cfg, run_id, "holder") is True
    claim = evidenceverify._claim_path(cfg, run_id)
    claim.write_text(json.dumps(
        {"token": "intruder", "pid": 999999, "heartbeat_at": 0}), encoding="utf-8")
    assert evidenceverify.take_close_claim(cfg, run_id, "intruder-2") is False
    evidenceverify.release_close_claim(cfg, run_id, "holder")
    assert evidenceverify.take_close_claim(cfg, run_id, "intruder-2") is True
    evidenceverify.release_close_claim(cfg, run_id, "intruder-2")


def test_scan_caps_refuse_instead_of_growing(tmp_path, monkeypatch):
    """F-006: entry and byte budgets are enforced, not advisory."""
    run_dir = tmp_path / "cap-run"
    run_dir.mkdir()
    (run_dir / "a.bin").write_text("aaaa", encoding="utf-8")
    (run_dir / "b.bin").write_text("bbbb", encoding="utf-8")
    monkeypatch.setattr(evidenceverify, "SCAN_MAX_ENTRIES", 1)
    with pytest.raises(evidenceverify.Incomplete):
        evidenceverify.scan_run_dir(run_dir)
    monkeypatch.setattr(evidenceverify, "SCAN_MAX_ENTRIES", 100)
    monkeypatch.setattr(evidenceverify, "SCAN_MAX_BYTES", 3)
    with pytest.raises(evidenceverify.Incomplete):
        evidenceverify.scan_run_dir(run_dir)


def test_verify_refuses_a_store_inside_the_run_dir(tmp_path, monkeypatch):
    """F-007: the reader refuses the containment itself, not just the start."""
    monkeypatch.setenv("HYPERV_MCP_STATE_DB",
                       str(tmp_path / "inner-run" / "state.db"))
    cfg = Config(unrestricted=True, host_write_roots=[str(tmp_path)])
    _install(cfg)
    (tmp_path / "inner-run").mkdir()
    out = ej.verify_run(str(tmp_path / "inner-run"))
    assert out.get("verified") is not True, out
    assert any("verifier store" in r for r in out.get("reasons") or []), out


def test_close_refuses_an_extra_malformed_record(tmp_path):
    """F-008: an added malformed record is rejected by name even when every
    original witness is intact (no other reason can mask it)."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "extra-bad-run"
    started = ej.start_run(str(run_dir), ["vm1"])
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok)
    ej.finish(tok, {"ok": True})
    bad = evidenceverify._run_dir(cfg, started["run_id"]) / "outcome" / "evt-bogus.json"
    bad.write_text("{not json", encoding="utf-8")
    out = ej.stop_run(started["run_id"])
    assert out.get("ok") is not True, out
    assert any("malformed" in r.lower() for r in out.get("reasons") or []), out
    assert evidenceverify.read_seal(cfg, started["run_id"]) is None


def test_create_run_rejects_null_identity_components(tmp_path):
    cfg = _cfg(tmp_path)
    run_id = "a" * 32
    with pytest.raises(ValueError, match="identity is incomplete"):
        evidenceverify.create_run(
            cfg, run_id=run_id, run_dir=str(tmp_path / "null-identity"),
            owner=None, vms=[], video=False, nonce="nonce",
            identity=(None, None))
    assert not (evidenceverify._run_dir(cfg, run_id) / "run.json").exists()


def test_successful_run_after_aborted_creation_is_discoverable_and_verifies(
        tmp_path, monkeypatch):
    """An aborted attempt at a path must not hide its later successful run."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "retry-same-root"
    real_create = evidenceverify.create_run
    fail_once = {"enabled": True}

    def create_then_fail(*args, **kwargs):
        result = real_create(*args, **kwargs)
        if fail_once["enabled"]:
            fail_once["enabled"] = False
            raise OSError("injected failure after durable run record")
        return result

    monkeypatch.setattr(evidenceverify, "create_run", create_then_fail)
    failed = ej.start_run(str(root), ["vm1"])
    assert failed.get("ok") is False, failed
    failed_doc = next(doc for doc in evidenceverify._run_docs(cfg)
                      if Path(doc.get("run_dir", "")) == root)
    transition_files = list((evidenceverify.verifier_root(cfg) / "transitions").glob("*.json"))
    assert transition_files, "failed creation did not leave transition evidence"
    assert failed_doc["run_id"] in fsidentity.find_aborted_run_dirs(cfg)

    if os.name == "posix":
        blocked = ej.start_run(str(root), ["vm1"])
        assert blocked.get("ok") is False and "barrier" in blocked["error"]
        parked = root.with_name("parked-attempt")
        unrelated = root.with_name("unrelated-directory")
        unrelated.mkdir()
        [transition] = [
            doc["transition_id"] for path in transition_files
            if (doc := json.loads(path.read_text(encoding="utf-8")))["phase"] == "barrier"
        ]
        # This private tmp_path is under exclusive test control. The recovery
        # operation never itself renames or deletes filesystem objects.
        root.rename(parked)
        with pytest.raises(fsidentity.IdentityError, match="parked identity"):
            fsidentity.recover_parked_root(cfg, root, unrelated, transition)
        assert fsidentity.has_root_barrier(cfg, root)
        root.mkdir()
        with pytest.raises(fsidentity.IdentityError, match="still exists"):
            fsidentity.recover_parked_root(cfg, root, parked, transition)
        root.rmdir()
        transitions = transition_files[0].parent
        other_root = tmp_path / "unrelated-barrier"
        other = fsidentity.Transition(cfg, other_root, None)
        other.barrier()
        other_before = other.path.read_bytes()
        corrupt = transitions / "invalid.json"
        corrupt.write_text("{", encoding="utf-8")
        assert fsidentity.has_root_barrier(cfg, tmp_path / "fresh-root")
        corrupt.unlink()
        records = set(transitions.glob("*.json"))
        identity = fsidentity.root_identity(parked)
        for claim in (evidenceverify._root_claim_path(cfg, root),
                      evidenceverify._identity_claim_path(cfg, identity)):
            claim.write_text("{}", encoding="utf-8")
            with pytest.raises(fsidentity.IdentityError, match="claim still exists"):
                fsidentity.recover_parked_root(cfg, root, parked, transition)
            assert claim.read_text(encoding="utf-8") == "{}"
            claim.unlink()

        def fail_sync(_path):
            raise OSError("injected sync failure")

        with monkeypatch.context() as failure:
            failure.setattr(fsidentity, "_sync_recovery_directory", fail_sync,
                            raising=False)
            with pytest.raises((OSError, fsidentity.IdentityError), match="injected sync failure"):
                fsidentity.recover_parked_root(cfg, root, parked, transition)
        assert set(transitions.glob("*.json")) == records
        assert fsidentity.has_root_barrier(cfg, root)
        publication_probe = tmp_path / "publication-probe.json"
        publication_probe.write_bytes(b"old")
        with monkeypatch.context() as failure:
            failure.setattr(fsidentity.os, "fsync", lambda _fd: fail_sync(None))
            with pytest.raises(OSError, match="injected sync failure"):
                fsidentity._publish_recovery(publication_probe, b"new")
        assert publication_probe.read_bytes() == b"old"
        assert not list(tmp_path.glob("publication-probe.*.tmp"))
        with monkeypatch.context() as failure:
            failure.setattr(fsidentity, "_sync_recovery_directory", fail_sync)
            with pytest.raises(fsidentity.IdentityError, match="commit uncertain"):
                fsidentity._publish_recovery(publication_probe, b"new")
        assert publication_probe.read_bytes() == b"new"
        sync = fsidentity._sync_recovery_directory
        for directory, error in ((evidenceverify.verifier_root(cfg) / "roots",
                                  "injected sync failure"),
                                 (transitions, "commit uncertain")):
            def fail_selected(path, directory=directory):
                if path == directory:
                    fail_sync(path)
                sync(path)

            with monkeypatch.context() as failure:
                failure.setattr(fsidentity, "_sync_recovery_directory", fail_selected)
                with pytest.raises(fsidentity.IdentityError, match=error):
                    fsidentity.recover_parked_root(cfg, root, parked, transition)
            assert set(transitions.glob("*.json")) == records
            if directory != transitions:
                assert fsidentity.has_root_barrier(cfg, root)
        assert json.loads((transitions / f"{transition}.json").read_text())["phase"] == "aborted"
        fsidentity.recover_parked_root(cfg, root, parked, transition)
        assert set(transitions.glob("*.json")) == records
        assert other.path.read_bytes() == other_before
        assert fsidentity.has_root_barrier(cfg, other_root)
        recovered = json.loads((transitions / f"{transition}.json").read_text(encoding="utf-8"))
        assert recovered["recovery"]["parked_root"] == str(parked)
        assert not fsidentity.has_root_barrier(cfg, root)
        assert (parked / "frames").is_dir()

    started = ej.start_run(str(root), ["vm1"])
    assert started.get("ok") is True, started
    run_id = started["run_id"]
    token = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    assert token is not None
    ej.arm(token)
    ej.finish(token, {"ok": True})
    stopped = ej.stop_run(run_id)
    assert stopped.get("ok") is True, stopped
    assert evidenceverify.find_run_by_dir(cfg, root).get("run_id") == run_id
    assert ej.verify_run(str(root)).get("verified") is True
    aborted = fsidentity.find_aborted_run_dirs(cfg)
    assert aborted and run_id not in aborted
    assert any(doc.get("run_id") in aborted
               for doc in evidenceverify._run_docs(cfg))


def test_release_root_propagates_path_claim_move_failure(tmp_path, monkeypatch):
    """A failed first move must leave both root claims in place."""
    cfg = _cfg(tmp_path)
    root = tmp_path / "claim-release-path-failure"
    run_id = "d" * 32
    root.mkdir()
    identity = evidenceverify.root_identity(root)
    evidenceverify.create_run(
        cfg, run_id=run_id, run_dir=root, owner=None, vms=[], video=False,
        nonce="claim-release-path", identity=identity)
    assert evidenceverify.claim_root(cfg, root, run_id, identity)[0]
    path_claim = evidenceverify._root_claim_path(cfg, root)
    identity_claim = evidenceverify._identity_claim_path(cfg, identity)

    def fail_path_move(source, destination):
        if Path(source) == path_claim:
            raise OSError("injected path claim move failure")
        raise AssertionError("identity claim must not move after path failure")

    monkeypatch.setattr(fsidentity, "_no_replace_move", fail_path_move)
    with pytest.raises(OSError, match="injected path claim move failure"):
        evidenceverify.release_root(cfg, root, run_id)
    assert path_claim.is_file()
    assert identity_claim.is_file()
    assert json.loads(path_claim.read_text(encoding="utf-8"))["run_id"] == run_id
    assert json.loads(identity_claim.read_text(encoding="utf-8"))["run_id"] == run_id


def test_release_root_propagates_identity_claim_move_failure(tmp_path, monkeypatch):
    """A failed second move leaves the identity claim as a fail-closed lock."""
    cfg = _cfg(tmp_path)
    root = tmp_path / "claim-release-identity-failure"
    run_id = "e" * 32
    root.mkdir()
    identity = evidenceverify.root_identity(root)
    evidenceverify.create_run(
        cfg, run_id=run_id, run_dir=root, owner=None, vms=[], video=False,
        nonce="claim-release-identity", identity=identity)
    assert evidenceverify.claim_root(cfg, root, run_id, identity)[0]
    path_claim = evidenceverify._root_claim_path(cfg, root)
    identity_claim = evidenceverify._identity_claim_path(cfg, identity)
    moved: list[Path] = []
    real_move = fsidentity._no_replace_move

    def fail_identity_move(source, destination):
        if Path(source) == identity_claim:
            raise OSError("injected identity claim move failure")
        moved.append(Path(source))
        return real_move(source, destination)

    monkeypatch.setattr(fsidentity, "_no_replace_move", fail_identity_move)
    with pytest.raises(OSError, match="injected identity claim move failure"):
        evidenceverify.release_root(cfg, root, run_id)
    assert moved == [path_claim]
    assert not path_claim.exists()
    assert identity_claim.is_file()
    assert json.loads(identity_claim.read_text(encoding="utf-8"))["run_id"] == run_id


def test_release_root_refuses_dangling_claim_symlink(tmp_path, monkeypatch):
    """R10: a dangling claim entry is malformed, not absent."""
    cfg = _cfg(tmp_path)
    root = tmp_path / "dangling-claims-root"
    run_id = "9" * 32
    root.mkdir()
    identity = evidenceverify.root_identity(root)
    evidenceverify.create_run(
        cfg, run_id=run_id, run_dir=root, owner=None, vms=[], video=False,
        nonce="dangling-claims", identity=identity)
    assert evidenceverify.claim_root(cfg, root, run_id, identity)[0]
    path_claim = evidenceverify._root_claim_path(cfg, root)
    identity_claim = evidenceverify._identity_claim_path(cfg, identity)
    path_claim.unlink()
    if os.name == "nt":
        # Model a dangling directory entry on Windows, where creating one can
        # require elevated symlink privileges. The read sees it missing; the
        # subsequent lstat sees the entry, as it would for a dangling link.
        real_lstat = os.lstat
        calls = {"count": 0}

        def dangling_entry_lstat(path):
            if Path(path) == path_claim:
                calls["count"] += 1
                if calls["count"] == 1:
                    raise FileNotFoundError(path)
                return SimpleNamespace(st_mode=0o120777, st_dev=1, st_ino=1,
                                       st_size=0)
            return real_lstat(path)

        monkeypatch.setattr(os, "lstat", dangling_entry_lstat)
    else:
        path_claim.symlink_to(tmp_path / "missing-claim-target")

    with pytest.raises(ValueError, match="unreadable"):
        evidenceverify.release_root(cfg, root, run_id)
    assert identity_claim.is_file()


def test_release_root_refuses_existing_unreadable_claims(tmp_path):
    """Malformed existing claims are not treated as absent claims."""
    cfg = _cfg(tmp_path)
    root = tmp_path / "unreadable-claims-root"
    run_id = "8" * 32
    root.mkdir()
    identity = evidenceverify.root_identity(root)
    evidenceverify.create_run(
        cfg, run_id=run_id, run_dir=root, owner=None, vms=[], video=False,
        nonce="unreadable-claims", identity=identity)
    assert evidenceverify.claim_root(cfg, root, run_id, identity)[0]
    path_claim = evidenceverify._root_claim_path(cfg, root)
    identity_claim = evidenceverify._identity_claim_path(cfg, identity)
    path_claim.write_text("{not json", encoding="utf-8")
    identity_claim.write_text("{also not json", encoding="utf-8")

    with pytest.raises(ValueError, match="unreadable"):
        evidenceverify.release_root(cfg, root, run_id)
    assert path_claim.exists()
    assert identity_claim.exists()


def test_wait_for_final_refuses_legacy_cached_final(tmp_path):
    cfg = _cfg(tmp_path)
    run_id = "f" * 32
    run_dir = evidenceverify._run_dir(cfg, run_id)
    run_dir.mkdir(parents=True)
    (run_dir / "run.json").write_text(json.dumps({
        "run_id": run_id, "run_dir": str(tmp_path / "legacy-root")}),
        encoding="utf-8")
    (run_dir / "final.json").write_text(json.dumps({"ok": True}), encoding="utf-8")
    with pytest.raises(ValueError, match="identity record"):
        evidenceverify.wait_for_final(cfg, run_id, timeout=0)


def test_operation_lease_denies_root_replacement_on_windows(tmp_path):
    """R8: an operation lease denies delete sharing on its retained root handle,
    so a replacement root cannot be moved in while the lease is held. On Windows
    artifact writes go through the pathname, so this share-mode invariant is what
    stops a replacement from receiving a write between validation and open."""
    if os.name != "nt":
        pytest.skip("Windows handle share-mode invariant")
    cfg = _cfg(tmp_path)
    root = tmp_path / "leased-root"
    root.mkdir()
    identity = fsidentity.root_identity(root)
    with fsidentity.IdentityLease(cfg, root, identity):
        replacement = tmp_path / "replacement"
        with pytest.raises(OSError):
            root.rename(replacement)
        assert root.is_dir()
        assert not replacement.exists()
    root.rename(tmp_path / "after-lease")
    assert (tmp_path / "after-lease").is_dir()


def test_pre_durable_creation_barrier_is_discoverable_and_recoverable(
        tmp_path, monkeypatch):
    """R21: a creation barrier installed before any durable run record must
    still record an aborted attempt and be resolvable by recover_parked_root."""
    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "pre-durable-barrier-root"

    def fail_create(*args, **kwargs):
        raise OSError("injected failure before durable run record")

    monkeypatch.setattr(evidenceverify, "create_run", fail_create)

    def fail_child_cleanup(*args, **kwargs):
        raise OSError("injected child cleanup failure")

    monkeypatch.setattr(fsidentity, "_remove_bound_empty_child",
                        fail_child_cleanup)

    failed = ej.start_run(str(root), ["vm1"])
    assert failed.get("ok") is False, failed
    assert fsidentity.has_root_barrier(cfg, root)

    transitions = evidenceverify.verifier_root(cfg) / "transitions"
    root_key = os.path.normcase(os.path.realpath(str(root)))
    barrier = next(
        doc for path in transitions.glob("*.json")
        if (doc := json.loads(path.read_text(encoding="utf-8")))
        and doc.get("phase") == "barrier" and doc.get("root_key") == root_key)
    # The aborted attempt must be discoverable even though no durable run
    # record exists (the pre-durable gap from review R21).
    assert barrier["run_id"] in fsidentity.find_aborted_run_dirs(cfg)

    if os.name == "posix":
        parked = root.with_name("parked-pre-durable")
        root.rename(parked)
        fsidentity.recover_parked_root(cfg, root, parked,
                                       barrier["transition_id"])
        assert not fsidentity.has_root_barrier(cfg, root)


def test_video_marker_retry_after_pre_seal_failure(tmp_path, monkeypatch):
    """R22: a pre-seal video failure leaves markers.json; a retry reuses the
    identical marker instead of failing on O_EXCL, and a differing marker is
    never clobbered."""
    import shutil

    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "video-marker-retry-root"
    started = ej.start_run(str(root), ["vm1"], video=True, agent="video-retry")
    assert started.get("ok") is True, started
    run = ej._RUNS[started["run_id"]]
    frame = run.frames_dir / "one.png"
    frame.write_bytes(b"frame-bytes")
    run.frames.append((1, "pre", "hyperv_console_press_key", frame))
    monkeypatch.setattr(shutil, "which", lambda command: "ffmpeg")

    class FakeProcess:
        returncode = 1

        def wait(self, timeout=None):
            return 1

    monkeypatch.setattr(subprocess, "Popen", lambda argv, **k: FakeProcess())
    marker_path = root / "markers.json"

    first = ej._maybe_video(run)
    assert first == {"video": None, "note": "ffmpeg exited 1"}, first
    assert marker_path.is_file()
    marker_before = marker_path.read_text(encoding="utf-8")

    # Retry after the pre-seal failure: the marker already exists.
    second = ej._maybe_video(run)
    assert second == {"video": None, "note": "ffmpeg exited 1"}, second
    assert marker_path.read_text(encoding="utf-8") == marker_before

    # A differing marker is not clobbered.
    marker_path.write_text("{}", encoding="utf-8")
    with pytest.raises(OSError, match="different content"):
        ej._maybe_video(run)


def test_stop_run_retry_assembles_video_after_pre_seal_failure(
        tmp_path, monkeypatch):
    """R22: a pre-seal finalization failure must not drop the video on the
    public retry. The first stop_run assembles the video then fails to seal;
    the retry recovers and re-assembles the video before sealing."""
    import shutil

    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "video-stop-retry-root"
    started = ej.start_run(str(root), ["vm1"], video=True,
                           agent="video-stop-retry")
    assert started.get("ok") is True, started
    run_id = started["run_id"]
    run = ej._RUNS[run_id]
    frame = run.frames_dir / "one.png"
    frame.write_bytes(b"frame-bytes")
    run.frames.append((1, "pre", "hyperv_console_press_key", frame))
    monkeypatch.setattr(shutil, "which", lambda command: "ffmpeg")

    class FakeProcess:
        returncode = 0

        def wait(self, timeout=None):
            return 0

    def fake_popen(argv, **kwargs):
        output = Path(argv[-1])
        if not output.is_absolute():
            output = Path(kwargs.get("cwd", root)) / output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"video-bytes")
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    real_seal = ej._seal_and_publish
    calls = {"n": 0}

    def seal_fail_once(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("injected pre-seal failure")
        return real_seal(*args, **kwargs)

    monkeypatch.setattr(ej, "_seal_and_publish", seal_fail_once)

    first = ej.stop_run(run_id, agent="video-stop-retry")
    assert first.get("ok") is False, first
    assert first.get("retryable") is True, first
    assert (root / "markers.json").is_file(), "pre-seal marker was not written"

    second = ej.stop_run(run_id, agent="video-stop-retry")
    assert second.get("ok") is True, second
    assert second.get("video") == str(root / "evidence.mp4"), second
    assert (root / "evidence.mp4").read_bytes() == b"video-bytes"


def test_stop_run_retry_recovers_video_before_marker_was_written(
        tmp_path, monkeypatch):
    """R23: a finalization failure BEFORE markers.json is written must not drop
    the video on the public retry. The retry recovers the frame list from the
    durable frames directory and assembles the video before sealing."""
    import shutil

    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "video-pre-marker-retry-root"
    started = ej.start_run(str(root), ["vm1"], video=True,
                           agent="video-pre-marker")
    assert started.get("ok") is True, started
    run_id = started["run_id"]
    run = ej._RUNS[run_id]
    # Durable frame source: a capture-time filename encoding seq and role.
    frame = run.frames_dir / "000001-abcd1234-pre.png"
    frame.write_bytes(b"frame-bytes")
    run.frames.append((1, "pre", "hyperv_console_press_key", frame))
    monkeypatch.setattr(shutil, "which", lambda command: "ffmpeg")

    class FakeProcess:
        returncode = 0

        def wait(self, timeout=None):
            return 0

    def fake_popen(argv, **kwargs):
        output = Path(argv[-1])
        if not output.is_absolute():
            output = Path(kwargs.get("cwd", root)) / output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"video-bytes")
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    # Fail the first finalization BEFORE the video marker is written.
    real_maybe_video = ej._maybe_video
    state = {"fail": True}

    def fail_before_marker(candidate):
        if state["fail"]:
            state["fail"] = False
            raise OSError("injected pre-marker failure")
        return real_maybe_video(candidate)

    monkeypatch.setattr(ej, "_maybe_video", fail_before_marker)

    first = ej.stop_run(run_id, agent="video-pre-marker")
    assert first.get("ok") is False, first
    assert first.get("retryable") is True, first
    assert not (root / "markers.json").exists(), "marker written before failure"

    second = ej.stop_run(run_id, agent="video-pre-marker")
    assert second.get("ok") is True, second
    assert second.get("video") == str(root / "evidence.mp4"), second
    assert (root / "evidence.mp4").read_bytes() == b"video-bytes"
    assert (root / "markers.json").is_file(), "retry did not write the marker"


def test_stop_run_retry_refuses_unusable_existing_marker(
        tmp_path, monkeypatch):
    """R23: an existing markers.json that differs from the recovered marker is
    not clobbered, and the run does not silently seal without the requested
    video; the retry fails closed and stays retryable."""
    import shutil

    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "video-unusable-marker-root"
    started = ej.start_run(str(root), ["vm1"], video=True,
                           agent="video-unusable")
    assert started.get("ok") is True, started
    run_id = started["run_id"]
    run = ej._RUNS[run_id]
    frame = run.frames_dir / "000002-beef5678-post.png"
    frame.write_bytes(b"frame-bytes")
    run.frames.append((2, "post", "hyperv_vm_start", frame))
    # An unusable (malformed) marker already on disk.
    differing = '{"markers": [{"seq": 9, "role": "pre"'
    (root / "markers.json").write_text(differing, encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda command: "ffmpeg")

    # Force the fresh-process recovery path (registry gone), the seam R23 owns.
    with ej._RUNS_LOCK:
        ej._RUNS.pop(run_id, None)

    result = ej.stop_run(run_id, agent="video-unusable")
    assert result.get("ok") is False, result
    assert result.get("retryable") is True, result
    # The differing marker is not clobbered.
    assert (root / "markers.json").read_text(encoding="utf-8") == differing
    # No video was silently sealed.
    assert not (root / "evidence.mp4").exists()


def test_reconstruct_video_run_restores_tool_from_journal(
        tmp_path, monkeypatch):
    """R23: the frames-directory fallback recovers each frame's tool from the
    durable journal, so a pre-marker retry restores full marker metadata."""
    import shutil

    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "video-tool-recovery-root"
    started = ej.start_run(str(root), ["vm1"], video=True, agent="video-tool")
    assert started.get("ok") is True, started
    run_id = started["run_id"]
    frame = ej._RUNS[run_id].frames_dir / "000003-cafe9876-pre.png"
    frame.write_bytes(b"frame-bytes")
    (root / "journal.jsonl").write_text(
        json.dumps({"tool": "hyperv_vm_shutdown",
                    "pre_frame_path": "frames/000003-cafe9876-pre.png"}) + "\n",
        encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda command: "ffmpeg")

    class FakeProcess:
        returncode = 0

        def wait(self, timeout=None):
            return 0

    def fake_popen(argv, **kwargs):
        output = Path(argv[-1])
        if not output.is_absolute():
            output = Path(kwargs.get("cwd", root)) / output
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b"video-bytes")
        return FakeProcess()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    doc = evidenceverify.find_run(cfg, run_id)
    assert doc is not None
    run = ej._reconstruct_video_run(doc, root, "video-tool", run_id)
    assert [p.name for _s, _r, _t, p in run.frames] == ["000003-cafe9876-pre.png"]
    assert run.frames[0][2] == "hyperv_vm_shutdown"  # tool recovered from journal
    with fsidentity.acquire_identity(cfg, root,
                                     evidenceverify._recorded_identity(doc)):
        result = ej._maybe_video(run)
    assert result.get("video") == str(root / "evidence.mp4"), result
    markers = json.loads(
        (root / "markers.json").read_text(encoding="utf-8"))["markers"]
    assert markers == [{"seq": 3, "role": "pre",
                        "tool": "hyperv_vm_shutdown",
                        "file": "000003-cafe9876-pre.png"}], markers
