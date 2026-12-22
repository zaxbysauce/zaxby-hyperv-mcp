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
from pathlib import Path

import pytest

from hyperv_mcp import evidencejournal as ej
from hyperv_mcp import evidenceverify
from hyperv_mcp.config import Config


def _cfg(tmp_path) -> Config:
    return Config(unrestricted=True, host_write_roots=[str(tmp_path)],
                  state_db_path=str(tmp_path / "state.db"))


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
