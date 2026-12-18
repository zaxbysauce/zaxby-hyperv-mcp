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
