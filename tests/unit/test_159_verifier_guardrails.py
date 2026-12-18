"""Guard tests added by the #159 fix for defects the frozen checks do not
isolate (implementation-review findings 1-4).

Not part of the frozen acceptance set: these are regression guards for the
verifier's own trust boundaries, written after the review that found them.
"""

from __future__ import annotations

import json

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
