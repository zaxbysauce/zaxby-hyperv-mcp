"""Issue #159b PRESERVING checks (P1, P2, P3): the existing journaling
behavior must not move.

All three are GREEN at base by design and must stay GREEN after the fix.

  P1 - a mutating call is journaled with its (sanitized) result and pre/post
       frame hashes while a run is open.
  P2 - typed text is recorded as its length only, never the text.
  P3 - with no run open, tools are unchanged: no journal, no files.

Surfaces: hyperv_mcp.evidencejournal (install / start_run / begin / arm /
finish). Host-free: tmp_path only, the screenshot seam writes a tiny real
frame file, no PowerShell, no ffmpeg, no network.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from hyperv_mcp import evidencejournal as ej
from hyperv_mcp.config import Config


@pytest.fixture(autouse=True)
def _vm_resolve_host_free(monkeypatch):
    """start_run resolves VM names to GUIDs via vmident.resolve (pswindows
    leg). Keep host-free: fixed GUID, as test_evidence_run_start_race does."""
    from types import SimpleNamespace

    from hyperv_mcp import vmident

    monkeypatch.setattr(
        vmident, "resolve",
        lambda cfg, vm_name="", vm_id="": SimpleNamespace(
            id=vm_id or "00000000-0000-0000-0000-000000000001",
            name=vm_name or "test-vm"))


HEX64 = re.compile(r"[0-9a-f]{64}")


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


def _shot(cfg, *, vm_name="", vm_id="", save_path="", width=1024, height=768):
    p = Path(save_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = f"frame-{p.name}".encode()
    p.write_bytes(data)
    return {"frame_hash": hashlib.sha256(data).hexdigest(), "saved_path": str(p)}


def _install(cfg: Config, shot=None) -> None:
    ej.install(get_config=lambda: cfg,
               is_mutating=lambda name: True,
               screenshot=shot or (lambda *a, **k: {}))


def _journal_lines(run_dir: Path) -> list[dict]:
    p = run_dir / "journal.jsonl"
    if not p.is_file():
        return []
    return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.strip()]


def _walk(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield str(k), v
            yield from _walk(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk(v)


# ---------------------------------------------------------------------------
# P1 - journaled call: result + pre/post frame hashes
# ---------------------------------------------------------------------------

def test_p1_mutating_call_journaled_with_result_and_frame_hashes(tmp_path):
    """P1: while a run is open, a mutating call appends one journal line with
    its sanitized result, and pre/post frame hashes around the dispatch."""
    cfg = _cfg(tmp_path)
    _install(cfg, shot=_shot)
    run_dir = tmp_path / "preserve-journal"
    started = ej.start_run(str(run_dir), ["vm1"])
    assert started.get("ok") is True, started

    tok = ej.begin("hyperv_console_press_key",
                   {"vm_name": "vm1", "key": "enter", "password": "hunter2"})
    assert tok is not None, "an open covering run must bind the mutating call"
    ej.arm(tok)
    ej.finish(tok, {"ok": True, "scancodes_sent": 2})

    lines = _journal_lines(run_dir)
    assert len(lines) == 1, f"exactly one journal line expected; got {lines}"
    line = lines[0]
    assert line.get("tool") == "hyperv_console_press_key", line
    assert line.get("dispatched") is True, line
    assert line.get("outcome") == "body", line
    result = line.get("result") or {}
    assert result.get("ok") is True, (
        f"the call's result must be journaled: {result!r}")
    assert result.get("scancodes_sent") == 2, result
    assert HEX64.fullmatch(str(line.get("pre_frame_hash") or "")), (
        f"a pre-frame hash must be recorded: {line.get('pre_frame_hash')!r}")
    assert HEX64.fullmatch(str(line.get("post_frame_hash") or "")), (
        f"a post-frame hash must be recorded: {line.get('post_frame_hash')!r}")
    # The journal stores frame paths run-relative; resolve against run_dir.
    assert (run_dir / str(line.get("pre_frame_path"))).is_file(), line
    assert (run_dir / str(line.get("post_frame_path"))).is_file(), line

    # Sanitized: the never-serialized credential appears nowhere, only its
    # length survives in the arguments.
    blob = json.dumps(line)
    assert "hunter2" not in blob, "the journal must never store a credential"
    arg_values = [v for _k, v in _walk(line.get("arguments") or {})]
    assert len("hunter2") in [v for v in arg_values
                             if isinstance(v, int) and not isinstance(v, bool)], (
        f"the credential must be recorded as its length; args: "
        f"{line.get('arguments')!r}")


# ---------------------------------------------------------------------------
# P2 - typed text: length only
# ---------------------------------------------------------------------------

def test_p2_typed_text_recorded_as_length_only(tmp_path):
    """P2: typed text is journaled as its LENGTH, never the text - neither
    from the arguments nor echoed back through the result."""
    secret = "S3cr3t-Typed-Text-159b"
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "preserve-redaction"
    started = ej.start_run(str(run_dir), ["vm1"])
    assert started.get("ok") is True, started

    tok = ej.begin("hyperv_console_type_text",
                   {"vm_name": "vm1", "text": secret})
    assert tok is not None
    ej.arm(tok)
    ej.finish(tok, {"ok": True, "text": secret})  # the tool echoes the text

    lines = _journal_lines(run_dir)
    assert len(lines) == 1, lines
    line = lines[0]
    blob = json.dumps(line)
    assert secret not in blob, (
        "typed text leaked into the journal (arguments or result): "
        f"{blob[:500]}")
    arg_values = [v for _k, v in _walk(line.get("arguments") or {})]
    assert len(secret) in [v for v in arg_values
                          if isinstance(v, int) and not isinstance(v, bool)], (
        "the typed text must be recorded as its length in the arguments; "
        f"got: {line.get('arguments')!r}")


# ---------------------------------------------------------------------------
# P3 - no run open: unchanged
# ---------------------------------------------------------------------------

def test_p3_no_run_no_journal_no_files(tmp_path):
    """P3: with no run open, the journal hooks are no-ops: begin returns None,
    every hook is a no-op, and nothing is written to disk."""
    cfg = _cfg(tmp_path)
    _install(cfg)

    def _tree() -> set[str]:
        return {str(p) for p in tmp_path.rglob("*") if p.is_file()}

    before = _tree()
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    assert tok is None, (
        "with no run open begin() must return None (all hooks no-op); "
        f"got {tok!r}")
    ej.arm(tok)
    ej.finish(tok, {"ok": True})
    ej.finish_if_unowned(tok, {"ok": True})
    assert ej.has_any_open_run() is False
    assert _tree() == before, (
        "with no run open the hooks must write nothing; new files: "
        f"{sorted(_tree() - before)}")
