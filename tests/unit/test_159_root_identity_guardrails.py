"""Issue #159 AC5-AC8 guardrails.

The filesystem identity provider and VM resolver are mocked seams.  The tests
use the real journal, verifier, server guard, and tasks interceptor modules.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from hyperv_mcp import evidencejournal as ej
from hyperv_mcp import evidenceverify, vmident
from hyperv_mcp.config import Config


@pytest.fixture(autouse=True)
def _identity_and_vm_seams(monkeypatch):
    ej.reset_for_tests()
    saved = (ej._get_config, ej._is_mutating, ej._screenshot)
    monkeypatch.setattr(
        evidenceverify, "root_identity", lambda path: ("vol-1", "file-1"),
        raising=False,
    )
    monkeypatch.setattr(
        vmident, "resolve",
        lambda cfg, vm_name="", vm_id="": vmident.VMRef(
            id="guid-1", name=vm_name or "vm-name"),
        raising=False,
    )
    from hyperv_mcp import console

    monkeypatch.setattr(console, "_NAME_GUID_HINTS", {}, raising=False)
    yield
    ej._get_config, ej._is_mutating, ej._screenshot = saved
    ej.reset_for_tests()


def _cfg(tmp_path) -> Config:
    return Config(
        unrestricted=True,
        host_write_roots=[str(tmp_path)],
        state_db_path=str(tmp_path / "state.db"),
    )


def _install(cfg: Config) -> None:
    ej.install(
        get_config=lambda: cfg,
        is_mutating=lambda name: True,
        screenshot=lambda *args, **kwargs: {},
    )


def _start(tmp_path, vms=None):
    cfg = _cfg(tmp_path)
    _install(cfg)
    result = ej.start_run(
        str(tmp_path / "run"), list(vms or []), agent="tester")
    assert result.get("ok") is True, result
    return cfg, Path(result["run_dir"]), result["run_id"]


def _capture(call):
    try:
        return call()
    except Exception as exc:  # a refusal may be an exception or an envelope
        return exc


def _text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, BaseException):
        return str(value)
    if isinstance(value, dict):
        return json.dumps(value, default=str)
    refusal = getattr(value, "refusal", "")
    if refusal:
        return str(refusal)
    return str(value)


def _assert_identity_refusal(value) -> None:
    if value is None:
        raise AssertionError("AC6 identity refusal required: None")
    if isinstance(value, dict) and value.get("ok") is True:
        raise AssertionError("AC6 identity refusal required: run accepted")
    text = _text(value)
    if "identity" not in text.lower():
        raise AssertionError("AC6 identity refusal required: " + text)


def _assert_ac5_refusal(value) -> None:
    if value is None:
        raise AssertionError("AC5 root identity refusal required: None")
    if isinstance(value, dict) and value.get("ok") is True:
        raise AssertionError("AC5 root identity refusal required: run accepted")
    text = _text(value).lower()
    if not any(word in text for word in (
            "identity", "alias", "reparse", "unsupported", "unstable")):
        raise AssertionError("AC5 root identity refusal required: " + text)


def _assert_legacy_refusal(value) -> None:
    if value is None:
        raise AssertionError("AC8 legacy identity refusal required: None")
    if isinstance(value, dict) and (
            value.get("ok") is True or value.get("verified") is True):
        raise AssertionError("AC8 legacy identity refusal required: authorized")
    text = _text(value).lower()
    if not (
            "legacy" in text
            or "path-only" in text
            or ("identity" in text and any(
                word in text for word in ("refus", "claim", "record")))):
        raise AssertionError("AC8 legacy identity refusal required: " + text)


def _mutable_identity(monkeypatch):
    current = ["vol-1", "file-1"]
    monkeypatch.setattr(
        evidenceverify, "root_identity", lambda path: tuple(current),
        raising=False,
    )
    return current


def _make_alias(target: Path, link: Path) -> None:
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError):
        pass
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True, text=True, timeout=30,
    )
    if proc.returncode != 0:
        pytest.fail(
            f"cannot create directory alias: {proc.stdout} {proc.stderr}")


# AC5: alias, unsupported, and unstable root creation -----------------------


@pytest.mark.parametrize("existing_claim", [False, True])
def test_ac5_alias_root_creation_refuses_before_artifacts(
        tmp_path, existing_claim):
    target = tmp_path / "target"
    target.mkdir()
    alias = tmp_path / "alias"
    _make_alias(target, alias)
    cfg = _cfg(tmp_path)
    _install(cfg)
    if existing_claim:
        claimed = evidenceverify.claim_root(cfg, target, "a" * 32)
        assert claimed[0] is True, claimed
        result = _capture(
            lambda: ej.start_run(str(alias), [], agent="tester"))
        _assert_ac5_refusal(result)
        assert not (target / "journal.jsonl").exists()
        assert not (target / "frames").exists()
        return

    # A safe first alias may be claimed. A later start through the other
    # pathname must be refused by object identity, not by a pathname message.
    first = _capture(lambda: ej.start_run(str(alias), [], agent="tester"))
    assert isinstance(first, dict) and first.get("ok") is True, first
    result = _capture(lambda: ej.start_run(str(target), [], agent="tester"))
    _assert_ac5_refusal(result)


def test_ac5_identity_claim_conflict_refuses_alias_race(tmp_path, monkeypatch):
    """Two path-distinct aliases of one object cannot both be admitted."""
    from hyperv_mcp import policy

    first_root = tmp_path / "first-root"
    second_root = tmp_path / "second-root"
    cfg = _cfg(tmp_path)
    _install(cfg)
    monkeypatch.setattr(
        evidenceverify, "root_identity", lambda path: ("vol-1", "same-file"),
        raising=False,
    )

    def distinct_canonical(_cfg, path):
        value = str(path)
        return policy.CanonicalPath(
            original=value, normalized=value, exists_prefix_resolved=value)

    monkeypatch.setattr(policy, "check_host_write", distinct_canonical)
    first = ej.start_run(str(first_root), [], agent="tester")
    second = ej.start_run(str(second_root), [], agent="tester")

    assert first.get("ok") is True, first
    _assert_ac5_refusal(second)
    assert not (second_root / "journal.jsonl").exists()
    assert not (second_root / "frames").exists()


@pytest.mark.parametrize("mode", ["unsupported", "unstable"])
def test_ac5_identity_provider_failure_refuses_before_artifacts(
        tmp_path, monkeypatch, mode):
    calls = []

    if mode == "unsupported":
        def identity(path):
            raise OSError("identity provider unsupported")
    else:
        def identity(path):
            calls.append(path)
            if len(calls) == 1:
                return ("vol-1", "file-1")
            return ("vol-1", "file-2")

    monkeypatch.setattr(
        evidenceverify, "root_identity", identity, raising=False)
    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "run"

    result = _capture(lambda: ej.start_run(str(root), [], agent="tester"))

    _assert_ac5_refusal(result)
    assert not (root / "journal.jsonl").exists()
    assert not (root / "frames").exists()
    if mode == "unstable":
        assert len(calls) >= 2, "the unstable provider was not re-read"


def test_ac5_concurrent_alias_creation_has_one_identity_claim(
        tmp_path, monkeypatch):
    """A refused creator makes no artifact-creation attempt."""
    from hyperv_mcp import policy

    parent = tmp_path / "parent"
    parent.mkdir()
    alias_parent = tmp_path / "alias-parent"
    _make_alias(parent, alias_parent)
    roots = [parent / "run", alias_parent / "run"]
    cfg = _cfg(tmp_path)
    _install(cfg)
    monkeypatch.setattr(
        evidenceverify, "root_identity", lambda path: ("vol-1", "same-file"),
        raising=False,
    )

    def screenshot(config, **kwargs):
        path = Path(kwargs["save_path"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"frame")
        return {"frame_hash": "a" * 64, "saved_path": str(path)}

    monkeypatch.setattr(ej, "_screenshot", screenshot)
    barrier = threading.Barrier(2)
    barrier_lock = threading.Lock()
    seen = set()
    real_check = policy.check_host_write

    def synchronized_check(config, path):
        key = str(path)
        with barrier_lock:
            first = key in {str(root) for root in roots} and key not in seen
            if first:
                seen.add(key)
        if first:
            barrier.wait(timeout=10)
        return real_check(config, path)

    monkeypatch.setattr(policy, "check_host_write", synchronized_check)
    local = threading.local()
    attempts = []
    real_mkdir = Path.mkdir
    real_create = evidenceverify.create_run

    def observing_mkdir(self, *args, **kwargs):
        root = getattr(local, "root", None)
        if root is not None and self.name == "frames":
            attempts.append(("frames_mkdir", root, str(self)))
        return real_mkdir(self, *args, **kwargs)

    def observing_create(config, **kwargs):
        root = getattr(local, "root", None)
        if root is not None:
            attempts.append(("create_run", root, kwargs.get("run_id")))
        return real_create(config, **kwargs)

    monkeypatch.setattr(Path, "mkdir", observing_mkdir)
    monkeypatch.setattr(evidenceverify, "create_run", observing_create)
    results = []
    lock = threading.Lock()

    def run(root):
        local.root = str(root)
        started = None
        lifecycle_error = None
        try:
            started = ej.start_run(str(root), ["vm1"], agent="tester")
            if isinstance(started, dict) and started.get("ok") is True:
                try:
                    token = ej.begin(
                        "hyperv_console_press_key",
                        {"vm_name": "vm1", "key": "enter"}, agent="tester")
                    ej.arm(token)
                    ej.finish(token, {"ok": True})
                except Exception as exc:
                    lifecycle_error = exc
        except Exception as exc:  # a refusal may be an exception
            started = exc
        finally:
            local.root = None
            with lock:
                results.append((root, started, lifecycle_error))

    threads = [threading.Thread(target=run, args=(root,)) for root in roots]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)
    assert all(not thread.is_alive() for thread in threads), "creation race hung"
    successes = [(root, started) for root, started, _error in results
                 if isinstance(started, dict) and started.get("ok") is True]
    assert len(successes) == 1, f"AC5 root identity refusal required: {results}"
    assert all(error is None for _root, _started, error in results), results
    winner_root = str(successes[0][0])
    winner_attempts = [a for a in attempts if a[1] == winner_root]
    assert any(a[0] == "frames_mkdir" for a in winner_attempts), attempts
    assert any(a[0] == "create_run" for a in winner_attempts), attempts
    loser_attempts = [a for a in attempts if a[1] != winner_root]
    assert loser_attempts == [], (
        f"AC5 root identity refusal required: loser artifact attempts {loser_attempts}")
    for _root, started, _error in results:
        if isinstance(started, dict) and started.get("ok") is True:
            continue
        _assert_ac5_refusal(started)


# AC6: changed identity before each artifact operation ----------------------


def test_ac6_changed_identity_refuses_admission_before_reservation(
        tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    _cfg_run = _start(tmp_path)
    identity[1] = "file-2"
    reservations = []

    def reserve(*args, **kwargs):
        reservations.append((args, kwargs))
        return {"event_id": "evt-1", "seq": 1}

    monkeypatch.setattr(evidenceverify, "reserve_event", reserve)
    result = _capture(lambda: ej.begin(
        "hyperv_console_press_key", {"vm_name": "vm1"}, agent="tester"))

    _assert_identity_refusal(result)
    assert reservations == [], "admission reserved an event after identity change"


def test_ac6_changed_identity_refuses_arm_before_dispatch_write(
        tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    _cfg_run = _start(tmp_path)
    token = ej.begin(
        "hyperv_console_press_key", {"vm_name": "vm1"}, agent="tester")
    assert token is not None
    identity[1] = "file-2"
    dispatches = []
    monkeypatch.setattr(
        evidenceverify, "mark_dispatch",
        lambda *args, **kwargs: dispatches.append((args, kwargs)))

    result = _capture(lambda: ej.arm(token))

    _assert_identity_refusal(result)
    assert dispatches == [], "arm wrote dispatch after identity change"
    assert token.dispatched is False


def test_ac6_changed_identity_refuses_finish_before_journal_write(
        tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    _cfg, run_dir, _run_id = _start(tmp_path)
    token = ej.begin(
        "hyperv_console_press_key", {"vm_name": "vm1"}, agent="tester")
    assert token is not None
    ej.arm(token)
    identity[1] = "file-2"
    journal = run_dir / "journal.jsonl"
    before = journal.read_bytes() if journal.exists() else None
    outcomes = []
    frames = []
    monkeypatch.setattr(
        evidenceverify, "mark_outcome",
        lambda *args, **kwargs: outcomes.append((args, kwargs)))
    monkeypatch.setattr(
        ej, "_screenshot", lambda *args, **kwargs: frames.append(kwargs))

    result = _capture(lambda: ej.finish(token, {"ok": True}))

    _assert_identity_refusal(result)
    after = journal.read_bytes() if journal.exists() else None
    assert after == before, "finish wrote a journal line after identity change"
    assert outcomes == [], "finish wrote an outcome after identity change"
    assert frames == [], "finish captured a frame after identity change"


def test_ac6_changed_identity_refuses_seal_write(tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    _cfg, run_dir, run_id = _start(tmp_path)
    identity[1] = "file-2"
    commits = []

    def commit(*args, **kwargs):
        commits.append((args, kwargs))
        raise RuntimeError("seal write attempted")

    monkeypatch.setattr(evidenceverify, "commit_seal", commit)
    result = _capture(
        lambda: ej._seal_and_publish(run_id, run_dir, "finalizer-token"))

    _assert_identity_refusal(result)
    assert commits == [], "seal commit was attempted after identity change"


def test_ac6_changed_identity_refuses_publication_write(tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    _cfg, run_dir, run_id = _start(tmp_path)
    identity[1] = "file-2"
    commits = []
    publications = []
    real_commit = evidenceverify.commit_seal

    def commit(*args, **kwargs):
        commits.append((args, kwargs))
        return real_commit(*args, **kwargs)

    def publish(*args, **kwargs):
        publications.append((args, kwargs))
        raise RuntimeError("publication write attempted")

    monkeypatch.setattr(evidenceverify, "commit_seal", commit)
    monkeypatch.setattr(evidenceverify, "publish_manifest", publish)
    result = _capture(
        lambda: ej._seal_and_publish(run_id, run_dir, "finalizer-token"))

    _assert_identity_refusal(result)
    assert commits == [], "seal commit preceded the identity refusal"
    assert publications == [], "publication was attempted after identity change"
    assert not (run_dir / "manifest.json").exists()


def test_ac6_changed_identity_refuses_stop_before_final_writes(
        tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    _cfg, run_dir, run_id = _start(tmp_path)
    identity[1] = "file-2"
    final_writes = []
    publications = []

    def write_final(*args, **kwargs):
        final_writes.append((args, kwargs))
        raise RuntimeError("final write attempted")

    def publish(*args, **kwargs):
        publications.append((args, kwargs))
        raise RuntimeError("publication write attempted")

    monkeypatch.setattr(evidenceverify, "write_final", write_final)
    monkeypatch.setattr(evidenceverify, "publish_manifest", publish)
    result = _capture(lambda: ej.stop_run(run_id, agent="tester"))

    _assert_identity_refusal(result)
    assert final_writes == [], "stop wrote a final record after identity change"
    assert publications == [], "stop published after identity change"
    assert not (run_dir / "manifest.json").exists()


def _completed_run(tmp_path):
    cfg, run_dir, run_id = _start(tmp_path, vms=["vm1"])
    token = ej.begin(
        "hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"},
        agent="tester")
    assert token is not None
    ej.arm(token)
    ej.finish(token, {"ok": True})
    return cfg, run_dir, run_id


def _sealed_current(tmp_path):
    cfg, run_dir, run_id = _completed_run(tmp_path)
    stopped = ej.stop_run(run_id, agent="tester")
    assert stopped.get("ok") is True, stopped
    return cfg, run_dir, run_id


def test_ac6_identity_change_during_finish_refuses_journal_and_outcome(
        tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    _cfg, run_dir, _run_id = _start(tmp_path)
    token = ej.begin(
        "hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"},
        agent="tester")
    assert token is not None
    ej.arm(token)
    journal = run_dir / "journal.jsonl"
    before = journal.read_bytes() if journal.exists() else None
    outcomes = []
    capture_calls = []

    def screenshot_and_replace(config, **kwargs):
        capture_calls.append(kwargs)
        identity[1] = "file-2"
        return {}

    monkeypatch.setattr(ej, "_screenshot", screenshot_and_replace)
    monkeypatch.setattr(
        evidenceverify, "mark_outcome",
        lambda *args, **kwargs: outcomes.append((args, kwargs)))

    result = _capture(lambda: ej.finish(token, {"ok": True}))

    _assert_identity_refusal(result)
    after = journal.read_bytes() if journal.exists() else None
    assert after == before, "finish wrote a journal line after mid-operation replacement"
    assert outcomes == [], "finish wrote an outcome after mid-operation replacement"
    assert not list((run_dir / "frames").glob("*post*.png")), (
        "finish wrote a post-change frame")


def test_ac6_identity_change_after_commit_refuses_publication(
        tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    _cfg, _run_dir, run_id = _completed_run(tmp_path)
    real_commit = evidenceverify.commit_seal
    commits = []
    publications = []

    def commit_and_replace(*args, **kwargs):
        commits.append((args, kwargs))
        result = real_commit(*args, **kwargs)
        identity[1] = "file-2"
        return result

    monkeypatch.setattr(evidenceverify, "commit_seal", commit_and_replace)
    monkeypatch.setattr(
        evidenceverify, "publish_manifest",
        lambda *args, **kwargs: publications.append((args, kwargs)))

    result = _capture(lambda: ej.stop_run(run_id, agent="tester"))

    _assert_identity_refusal(result)
    assert commits, "the commit boundary was not reached"
    assert publications == [], "publication followed a mid-operation identity change"


def test_ac6_identity_change_during_verify_run_refuses_verdict(
        tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    _cfg, run_dir, _run_id = _sealed_current(tmp_path)
    real_scan = evidenceverify.scan_run_dir

    def scan_and_replace(*args, **kwargs):
        result = real_scan(*args, **kwargs)
        identity[1] = "file-2"
        return result

    monkeypatch.setattr(evidenceverify, "scan_run_dir", scan_and_replace)
    result = _capture(lambda: ej.verify_run(str(run_dir), admin=True))

    _assert_identity_refusal(result)


def test_ac6_identity_change_during_verify_sealed_refuses_verdict(
        tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    cfg, run_dir, run_id = _sealed_current(tmp_path)
    real_scan = evidenceverify.scan_run_dir

    def scan_and_replace(*args, **kwargs):
        result = real_scan(*args, **kwargs)
        identity[1] = "file-2"
        return result

    monkeypatch.setattr(evidenceverify, "scan_run_dir", scan_and_replace)
    result = _capture(lambda: evidenceverify.verify_sealed(
        cfg, {"run_id": run_id, "run_dir": str(run_dir)}))

    _assert_identity_refusal(result)


def test_ac6_identity_change_during_attest_sealed_refuses_republication(
        tmp_path, monkeypatch):
    identity = _mutable_identity(monkeypatch)
    cfg, run_dir, run_id = _sealed_current(tmp_path)
    seal = evidenceverify.read_seal(cfg, run_id)
    assert seal is not None
    publications = []
    candidate_bytes = (run_dir / "manifest.json").read_bytes()
    (run_dir / "manifest.json").unlink()
    verdict_calls = []

    def changed_verdict(*args, **kwargs):
        verdict_calls.append((args, kwargs))
        if len(verdict_calls) == 1:
            identity[1] = "file-2"
            return {"ok": False, "verified": False, "run_id": run_id,
                    "manifest_digest": "", "reasons": ["identity changed"]}
        return {"ok": True, "verified": True, "run_id": run_id,
                "manifest_digest": seal.get("manifest_digest", "")}

    monkeypatch.setattr(evidenceverify, "verify_sealed", changed_verdict)
    monkeypatch.setattr(
        evidenceverify, "manifest_bytes", lambda *args, **kwargs: candidate_bytes)
    monkeypatch.setattr(
        evidenceverify, "publish_manifest",
        lambda *args, **kwargs: publications.append((args, kwargs)))

    result = _capture(lambda: ej._attest_sealed(
        cfg, run_id, run_dir, seal))

    _assert_identity_refusal(result)
    assert publications == [], "sealed attestation republished after identity change"


def test_ac6_final_containment_change_during_verification_refuses(
        tmp_path, monkeypatch):
    from hyperv_mcp import policy

    cfg = Config(
        unrestricted=False,
        host_write_roots=[str(tmp_path)],
        state_db_path=str(tmp_path / "state.db"),
    )
    _install(cfg)
    run_dir = tmp_path / "run"
    started = ej.start_run(str(run_dir), ["vm1"], agent="tester")
    assert started.get("ok") is True, started
    run_id = started["run_id"]
    token = ej.begin(
        "hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"},
        agent="tester")
    assert token is not None
    ej.arm(token)
    ej.finish(token, {"ok": True})
    stopped = ej.stop_run(run_id, agent="tester")
    assert stopped.get("ok") is True, stopped
    doc = evidenceverify.find_run_by_dir(cfg, str(run_dir))
    assert doc is not None

    scan_done = [False]
    policy_calls = []
    real_scan = evidenceverify.scan_run_dir
    real_check = policy.check_host_write

    def scan_and_mark(*args, **kwargs):
        result = real_scan(*args, **kwargs)
        scan_done[0] = True
        return result

    def deny_final_path(config, path):
        same_root = str(path).casefold() == str(run_dir).casefold()
        policy_calls.append((scan_done[0], same_root))
        if scan_done[0] and same_root:
            raise policy.PolicyDenied(
                "host write", "path outside configured host_write_roots")
        return real_check(config, path)

    monkeypatch.setattr(evidenceverify, "scan_run_dir", scan_and_mark)
    monkeypatch.setattr(policy, "check_host_write", deny_final_path)

    def assert_containment_refusal(result):
        if isinstance(result, policy.PolicyDenied):
            text = str(result).lower()
            assert "host write" in text or "path outside" in text, (
                "AC6 identity refusal required: wrong containment failure")
            return
        assert isinstance(result, dict), (
            "AC6 identity refusal required: containment was not refused")
        assert result.get("ok") is False and result.get("verified") is False, (
            f"AC6 identity refusal required: {result}")
        text = (" ".join(result.get("reasons") or []) + " " +
                str(result.get("error") or "")).lower()
        assert "host write" in text or "path outside" in text or "containment" in text, (
            f"AC6 identity refusal required: {result}")

    for entry in ("journal", "direct"):
        scan_done[0] = False
        policy_calls.clear()
        if entry == "journal":
            result = _capture(lambda: ej.verify_run(str(run_dir), admin=True))
        else:
            result = _capture(
                lambda: evidenceverify.verify_sealed(cfg, doc))
        assert_containment_refusal(result)
        assert any(after and same for after, same in policy_calls), (
            "AC6 identity refusal required: final path policy was not called "
            f"after scanning through {entry}")


# AC7: cold VM resolution on ordinary and tasks admission -------------------


def _ac7_start(tmp_path, monkeypatch, calls, *, fail_cold=False):
    def resolve(cfg, vm_name="", vm_id=""):
        calls.append((vm_name, vm_id))
        raw = vm_id or vm_name
        if raw in ("other-guid", "guid-1"):
            return vmident.VMRef(id=raw, name=raw)
        if raw in ("cold-name", "cold-plan"):
            if fail_cold:
                raise ValueError("unresolved VM")
            return vmident.VMRef(id="guid-1", name=raw)
        raise ValueError(f"unexpected VM reference: {raw}")

    monkeypatch.setattr(vmident, "resolve", resolve)
    _cfg, run_dir, run_id = _start(
        tmp_path, vms=["other-guid", "guid-1"])
    calls.clear()
    return run_dir, run_id


@pytest.mark.parametrize("arguments,expected", [
    ({"vm_name": "cold-name", "key": "enter"}, {"cold-name"}),
    ({"vm_id": "guid-1"}, {"guid-1"}),
    ({"plans": [{"vm_name": "cold-plan"}, {"vm_id": "guid-1"}]},
     {"cold-plan", "guid-1"}),
])
def test_ac7_begin_resolves_cold_identities_before_coverage(
        tmp_path, monkeypatch, arguments, expected):
    calls = []
    _run_dir, _run_id = _ac7_start(tmp_path, monkeypatch, calls)

    token = ej.begin("hyperv_console_press_key", arguments, agent="tester")

    assert token is not None, "VM identity cold identity was not admitted"
    observed = {value for pair in calls for value in pair if value}
    assert expected <= observed, f"VM identity resolver calls: {calls}"
    assert "guid-1" in set(token.vm_ids), token.vm_ids


@pytest.mark.parametrize("arguments", [
    {"vm_name": "cold-name", "key": "enter"},
    {"plans": [{"vm_name": "cold-plan"}]},
])
def test_ac7_resolver_failure_is_an_explicit_refusal(
        tmp_path, monkeypatch, arguments):
    calls = []
    _ac7_start(tmp_path, monkeypatch, calls, fail_cold=True)

    result = _capture(
        lambda: ej.begin("hyperv_console_press_key", arguments, agent="tester"))

    assert result is not None, "VM identity None is not an admission refusal"
    if isinstance(result, BaseException):
        assert isinstance(result, ej.JournalReservationRefused), result
        assert "unresolved VM" in str(result), result
        return
    if isinstance(result, dict):
        assert result.get("ok") is not True, result
        assert "unresolved VM" in _text(result), result
        return
    refusal = getattr(result, "refusal", "")
    assert refusal, "begin returned a token without a refusal"
    with pytest.raises(ej.JournalReservationRefused):
        ej.arm(result)


def _payload(result):
    if isinstance(result, dict):
        return result
    if isinstance(result, tuple):
        result = result[0]
    content = getattr(result, "content", result)
    texts = [part for part in content if getattr(part, "type", "") == "text"]
    assert texts, f"no text envelope: {result!r}"
    return json.loads(texts[0].text)


def _refusing_begin(monkeypatch):
    def begin(*args, **kwargs):
        raise ej.JournalReservationRefused("unresolved VM")

    monkeypatch.setattr(ej, "begin", begin)
    monkeypatch.setattr(ej, "has_any_open_run", lambda: True)


def test_ac7_ordinary_guard_catches_reservation_refusal(tmp_path, monkeypatch):
    from hyperv_mcp import server as server_module

    _refusing_begin(monkeypatch)
    body_calls = []

    class FakeTool:
        name = "hyperv_console_press_key"
        parameters = {"properties": {
            "vm_name": {"type": "string"}, "key": {"type": "string"}}}

        def __init__(self):
            self.run = self._run

        async def _run(self, arguments, context=None, convert_result=False, **kwargs):
            body_calls.append("body")
            return {"ok": True}

    tool = FakeTool()
    manager = SimpleNamespace(_tools={tool.name: tool})
    mcp = SimpleNamespace(_tool_manager=manager)
    server_module._harden_tools(mcp)

    result = _capture(lambda: asyncio.run(tool.run(
        {"vm_name": "cold-name", "key": "enter"}, context=None)))

    assert not isinstance(result, BaseException), (
        f"VM identity ordinary guard leaked {result!r}")
    payload = _payload(result)
    assert payload.get("error_class") == "evidence_admission_refused", payload
    assert body_calls == [], "ordinary body ran after admission refusal"


def test_ac7_tasks_interceptor_catches_reservation_refusal(
        tmp_path, monkeypatch):
    from hyperv_mcp import operations

    _refusing_begin(monkeypatch)
    cfg = _cfg(tmp_path)
    gate_calls = []
    body_calls = []

    def gate(name, arguments):
        gate_calls.append(name)
        return None, None

    def tool_resolver(name):
        def body(*args, **kwargs):
            body_calls.append(name)
            return {"ok": True}
        return body

    ext = operations.tasks_extension(
        cfg, gate, tool_resolver, lambda: None)
    capabilities = SimpleNamespace(
        extensions={operations._TASKS_IDENTIFIER: {}})
    ctx = SimpleNamespace(
        session=SimpleNamespace(client_capabilities=capabilities))
    params = SimpleNamespace(
        name="hyperv_checkpoint_create",
        arguments={"vm_name": "cold-name"},
    )

    result = _capture(lambda: asyncio.run(
        ext.intercept_tool_call(params, ctx, None)))

    assert not isinstance(result, BaseException), (
        f"VM identity tasks interceptor leaked {result!r}")
    payload = _payload(result)
    assert payload.get("error_class") == "evidence_admission_refused", payload
    assert gate_calls == [], "tasks gate ran after admission refusal"
    assert body_calls == [], "tasks body ran after admission refusal"


# AC8: path-only legacy records fail closed ---------------------------------


def _sealed_legacy(tmp_path, *, with_claim=False):
    cfg, run_dir, run_id = _start(tmp_path, vms=["vm1"])
    token = ej.begin(
        "hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"},
        agent="tester")
    assert token is not None
    ej.arm(token)
    ej.finish(token, {"ok": True})
    stopped = ej.stop_run(run_id, agent="tester")
    assert stopped.get("ok") is True, stopped
    if with_claim:
        claimed = evidenceverify.claim_root(cfg, run_dir, run_id)
        assert claimed[0] is True, claimed
    original = evidenceverify.find_run(cfg, run_id) or {}
    legacy = {
        "run_id": run_id,
        "run_dir": str(run_dir),
        "run_dir_key": evidenceverify._canonical(run_dir),
        "owner": "tester",
        "vms": ["vm1"],
        "video": False,
        "nonce": original.get("nonce", "legacy"),
        "policy_version": original.get(
            "policy_version", getattr(evidenceverify, "POLICY_VERSION", "1")),
        "created_at": original.get("created_at", "2026-01-01T00:00:00Z"),
    }
    record = evidenceverify._run_dir(cfg, run_id) / "run.json"
    record.write_text(json.dumps(legacy), encoding="utf-8")
    return cfg, run_dir, run_id


def test_ac8_legacy_verify_refuses_instead_of_authorizing(tmp_path):
    _cfg, run_dir, _run_id = _sealed_legacy(tmp_path)

    result = _capture(lambda: ej.verify_run(str(run_dir), admin=True))

    _assert_legacy_refusal(result)


def test_ac8_legacy_fresh_process_recovery_refuses_writes(
        tmp_path, monkeypatch):
    cfg, _run_dir, run_id = _sealed_legacy(tmp_path)
    final = evidenceverify._run_dir(cfg, run_id) / "final.json"
    final.unlink(missing_ok=True)
    writes = []

    def write_final(*args, **kwargs):
        writes.append((args, kwargs))
        raise RuntimeError("recovery final write attempted")

    monkeypatch.setattr(evidenceverify, "write_final", write_final)
    ej.reset_for_tests()
    result = _capture(lambda: ej.stop_run(run_id, agent="tester"))

    _assert_legacy_refusal(result)
    assert writes == [], "legacy recovery attempted a final write"


def test_ac8_legacy_publication_refuses_manifest_write(
        tmp_path, monkeypatch):
    _cfg, run_dir, run_id = _sealed_legacy(tmp_path)
    (run_dir / "manifest.json").unlink(missing_ok=True)
    publications = []

    def publish(*args, **kwargs):
        publications.append((args, kwargs))
        raise RuntimeError("legacy publication write attempted")

    monkeypatch.setattr(evidenceverify, "publish_manifest", publish)
    result = _capture(
        lambda: ej._seal_and_publish(run_id, run_dir, "finalizer-token"))

    _assert_legacy_refusal(result)
    assert publications == [], "AC8 legacy identity refusal required: publication was attempted"
    assert not (run_dir / "manifest.json").exists()


def test_ac8_legacy_root_release_refuses(tmp_path):
    cfg, run_dir, run_id = _sealed_legacy(tmp_path, with_claim=True)

    result = _capture(
        lambda: evidenceverify.release_root(cfg, run_dir, run_id))

    _assert_legacy_refusal(result)
