"""Issue #159b acceptance checks: durable evidence-run state (C1, C2, C3, C8).

Base revision: c8a02568. Written against the issue contract only; no fix
exists in this worktree.

Classes:
  C1 DISCRIMINATING - a durable attempt/event reservation exists before the
                      tool body is dispatched, and each bound call gets a
                      unique event identity. It drives only the existing
                      begin()/finish() surface: at base nothing durable is
                      written, which is an ordinary assertion failure (RED),
                      not a missing-symbol error.
  C2 DISCRIMINATING - a call whose body executed is never recorded as
                      undispatched (it is dispatched, or an explicit
                      pre-effect refusal).
  C3 DISCRIMINATING - a second close of the same run returns the same final
                      result instead of an unknown-run error, and exactly one
                      manifest is published.
  C8 DISCRIMINATING - a journal append failure is recorded and the run is not
                      certified complete; the application action is not
                      re-run.

Surfaces: hyperv_mcp.evidencejournal (start_run / begin / arm / finish /
stop_run). Internal seams used, each named at its use: the module registry
(_RUNS, _RUNS_LOCK and the _Run fields state / journal_path / run_dir) and
install(). Host-free and deterministic: tmp_path only, the screenshot seam
returns {}, no PowerShell, no ffmpeg, no network.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import hyperv_mcp.server as server_module
from hyperv_mcp import console, pswindows, vmident
from hyperv_mcp import evidencejournal as ej
from hyperv_mcp.config import Config

HEX64 = re.compile(r"[0-9a-f]{64}")


def _cfg(tmp_path) -> Config:
    return Config(unrestricted=True, host_write_roots=[str(tmp_path)],
                  state_db_path=str(tmp_path / "state.db"))


@pytest.fixture(autouse=True)
def _seams_and_registry():
    """Undo install() and drop leaked runs (base leaks open runs by design)."""
    saved = (ej._get_config, ej._is_mutating, ej._screenshot)
    yield
    ej._get_config, ej._is_mutating, ej._screenshot = saved
    with ej._RUNS_LOCK:
        ej._RUNS.clear()


@pytest.fixture(autouse=True)
def _stub_vm_resolve(monkeypatch):
    """start_run resolves VM names to GUIDs via vmident.resolve (pswindows
    leg). Keep the run host-free: return a fixed GUID, as the sibling
    test_evidence_run_start_race does."""
    monkeypatch.setattr(
        vmident, "resolve",
        lambda cfg, vm_name="", vm_id="": SimpleNamespace(
            id=vm_id or "00000000-0000-0000-0000-000000000001"))


def _install(cfg: Config) -> None:
    ej.install(get_config=lambda: cfg,
               is_mutating=lambda name: True,
               screenshot=lambda *a, **k: {})


def _journal_lines(run_dir: Path) -> list[dict]:
    p = run_dir / "journal.jsonl"
    if not p.is_file():
        return []
    return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.strip()]


def _durable_texts(root: Path) -> dict[str, str]:
    """Every readable file under root except frame captures, as text."""
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if not p.is_file() or "frames" in p.parts:
            continue
        try:
            out[str(p)] = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    return out


def _id_tokens(blob: str) -> set[str]:
    """Event/attempt identity-looking tokens (uuid-hex runs, evt-N, attempt-N)."""
    return (set(re.findall(r"[0-9a-f]{8,}", blob, re.I))
            | set(re.findall(r"(?:evt|event|attempt|call)[-_ ]?\d+", blob, re.I)))


# ---- real MCP dispatch harness (shared by C2 and C8) -----------------------

def _boot(tmp_path: Path):
    """Boot the real server the way tests/unit/test_evidence_run_journal.py
    does: a per-test config file, a module reload, and bootstrap()."""
    cfg_file = tmp_path / "mcp-cfg.json"
    cfg_file.write_text(json.dumps({
        "unrestricted": True,
        "audit_log_path": str(tmp_path / "audit.jsonl"),
    }), encoding="utf-8")
    mod = importlib.reload(server_module)
    mod.bootstrap({"HYPERV_MCP_CONFIG": str(cfg_file)})
    return mod


def _call(mcp, tool: str, args: dict) -> dict:
    """Drive a registered tool through call_tool; parse its first text block."""
    result = asyncio.run(mcp.call_tool(tool, args))
    content = result[0] if isinstance(result, tuple) else result
    if not isinstance(content, list) and hasattr(content, "content"):
        content = content.content
    texts = [c for c in content if getattr(c, "type", "") == "text"]
    assert texts, f"expected a text envelope block for {tool}"
    return json.loads(texts[0].text)


def _stub_ps(monkeypatch) -> None:
    """No PowerShell leg ever runs: every script returns an empty success."""
    monkeypatch.setattr(
        pswindows, "run_ps",
        lambda script, **kw: pswindows.PSResult(stdout="", returncode=0))


# ---------------------------------------------------------------------------
# C1 - durable attempt/event reservation before dispatch (AC1)
# ---------------------------------------------------------------------------

def test_c1_attempt_record_reserved_before_dispatch(tmp_path):
    """AC1: a mutating call bound to an open run reserves a UNIQUE event id
    and a durable attempt record BEFORE its body is dispatched.

    DISCRIMINATING (reclassified in the CHECK_WRONG wave, PC-1): the check
    drives only the existing begin()/finish() surface. At base the run state
    is memory-only (evidencejournal._RUNS) and begin() writes nothing
    durable, so it fails as an ordinary assertion - base log: "no durable
    record appeared under tmp_path" - which is RED, not a missing-symbol
    ERROR. The check discovers the record generically (any new/changed
    non-frame file content under tmp_path between begin() calls) instead of
    pinning a filename, and asserts only the contract's observables: the
    record exists at bind time (before arm/dispatch), names the tool, and
    carries a per-call-unique identity.

    Not witnessed here: the "reservation cannot be made -> refuse before any
    effect" branch (no controllable reservation seam exists at base).
    """
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "durable-run"
    started = ej.start_run(str(run_dir), ["vm1"])
    assert started.get("ok") is True, started

    before = _durable_texts(tmp_path)
    tok1 = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    assert tok1 is not None, "begin() must bind the open run for a mutating call"
    after1 = _durable_texts(tmp_path)
    changed1 = {k: v for k, v in after1.items() if before.get(k) != v}
    assert changed1, (
        "begin() must reserve a durable attempt record before the tool body "
        "is dispatched; no durable record appeared under tmp_path "
        f"(files before: {sorted(before)}, after: {sorted(after1)})")
    blob1 = "\n".join(changed1.values())
    assert "hyperv_console_press_key" in blob1, (
        "the durable attempt record must identify the bound tool; got: "
        f"{blob1[:400]!r}")

    tok2 = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "space"})
    assert tok2 is not None
    after2 = _durable_texts(tmp_path)
    changed2 = {k: v for k, v in after2.items() if after1.get(k) != v}
    assert changed2, "the second bound call must also reserve a durable record"
    blob2 = "\n".join(changed2.values())
    only1 = _id_tokens(blob1) - _id_tokens(blob2)
    only2 = _id_tokens(blob2) - _id_tokens(blob1)
    assert only1 and only2, (
        "each bound call must reserve a UNIQUE event id; the two records "
        f"share every identity token (ids1: {sorted(_id_tokens(blob1))}, "
        f"ids2: {sorted(_id_tokens(blob2))})")

    ej.finish(tok1, {"ok": True})
    ej.finish(tok2, {"ok": True})


# ---------------------------------------------------------------------------
# C2 - a body that executed is never recorded undispatched (AC2)
# ---------------------------------------------------------------------------

def test_c2_close_between_bind_and_arm_never_records_undispatched(
        tmp_path, monkeypatch):
    """AC2: when the run closes between a call's bind and its arm, the call is
    recorded either as dispatched with its terminal outcome, or as an
    explicit pre-effect refusal - never as undispatched after its body ran.

    DISCRIMINATING: base's arm_pre() returns silently once the run is not
    open, so finish() writes dispatched=False with outcome="body" for a call
    whose body executed.

    Two legs: (A) registry level - the run is placed in "closing" through the
    module registry (_RUNS[_RUNS_LOCK].state) to model stop's admission close
    deterministically; (B) the REAL MCP dispatch path - the server is booted
    (bootstrap + a fake PowerShell transport), a run is opened through
    hyperv_evidence_run_start, a mutating console tool is dispatched on a
    thread and parked at evidencejournal.arm, the main thread applies the
    same close-admission transition stop_run performs first (state ->
    "closing" under _RUNS_LOCK), and the call is released. A full cross-thread
    stop_run is deliberately not used: its drain waits on the parked call's
    inflight reservation, so it would deadlock by design rather than race.

    Leg (C) drives the DETACHED runner route: hyperv_guest_run is in
    operations.DETACHABLE_TOOLS, so it is called with detach=True, the real
    runner parks at evidencejournal.arm (operations._run_detached), the same
    close-admission transition is applied, the runner is released, and its
    journal line is asserted. Leg (D) drives the TASK-CAPABLE route with the
    harness pattern of tests/unit/test_e03_tasks_bridge.py:257-347 (a real
    ClientSession over InMemoryTransport, the tasks extension and
    session.call_tool(..., allow_claimed=True), borrowed by importing
    _drive); the production interceptor binds at operations.py:2121-2126 and
    starts the runner at :2546-2550. The run of leg D is opened directly as
    agent "task-agent" (start_run's agent parameter) so it covers the
    session's authenticated identity.
    """
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "closed-mid-call"
    started = ej.start_run(str(run_dir), ["vm1"])
    assert started.get("ok") is True, started

    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    assert tok is not None
    with ej._RUNS_LOCK:
        ej._RUNS[started["run_id"]].state = "closing"

    # The body executes exactly once (the arm/finish pair is its guard).
    body_runs = []
    ej.arm(tok)
    body_runs.append("executed")
    ej.finish(tok, {"ok": True})

    assert len(body_runs) == 1
    lines = _journal_lines(run_dir)
    assert lines, "the terminal outcome of the bound call must be recorded"
    line = lines[-1]
    dispatched = line.get("dispatched")
    outcome = str(line.get("outcome") or "").lower()
    assert dispatched is True or "refus" in outcome, (
        "a call whose body executed must never be recorded as undispatched "
        "(the record must say dispatched=True with its terminal outcome, or "
        f"an explicit pre-effect refusal); got dispatched={dispatched!r} "
        f"outcome={outcome!r} line={json.dumps(line)[:400]}")

    # ---- leg B: the same race through the real MCP dispatch path ----------
    mod = _boot(tmp_path)
    try:
        _stub_ps(monkeypatch)
        mcp = mod.get_mcp()
        mcp_run_dir = tmp_path / "mcp-race-run"
        start = _call(mcp, "hyperv_evidence_run_start",
                      {"run_dir": str(mcp_run_dir), "vms": ["vm1"]})
        assert start.get("ok") is True, start
        rid = start["run_id"]

        real_arm = ej.arm
        parked = threading.Event()
        release = threading.Event()

        def parking_arm(token):
            parked.set()
            release.wait(timeout=5)
            return real_arm(token)

        monkeypatch.setattr(ej, "arm", parking_arm)
        calls: list[dict] = []
        worker = threading.Thread(
            target=lambda: calls.append(_call(
                mcp, "hyperv_console_press_key",
                {"vm_name": "vm1", "key": "enter"})),
            daemon=True)
        worker.start()
        assert parked.wait(timeout=5), (
            "the mutating call never reached evidencejournal.arm")
        with ej._RUNS_LOCK:
            live = ej._RUNS.get(rid)
            if live is not None:
                live.state = "closing"      # stop_run's first transition
        release.set()
        worker.join(timeout=10)
        assert not worker.is_alive(), "the dispatched call did not finish"
        assert len(calls) == 1, calls

        mcp_lines = _journal_lines(mcp_run_dir)
        mcp_line = next((r for r in mcp_lines
                         if r.get("tool") == "hyperv_console_press_key"), None)
        assert mcp_line is not None, (
            "the dispatched mutating call left no journal line; "
            f"tools seen: {[r.get('tool') for r in mcp_lines]}")
        mcp_disp = mcp_line.get("dispatched")
        mcp_outcome = str(mcp_line.get("outcome") or "").lower()
        assert mcp_disp is True or "refus" in mcp_outcome, (
            "a call dispatched through the real MCP path whose body executed "
            "must never be recorded as undispatched (dispatched=True with its "
            "terminal outcome, or an explicit refusal); got "
            f"dispatched={mcp_disp!r} outcome={mcp_outcome!r}")

        # ---- leg C: the detached runner route --------------------------
        det_dir = tmp_path / "detached-run"
        det_start = _call(mcp, "hyperv_evidence_run_start",
                          {"run_dir": str(det_dir), "vms": ["vm1"]})
        assert det_start.get("ok") is True, det_start
        det_id = det_start["run_id"]
        det_parked = threading.Event()
        det_release = threading.Event()

        def parking_arm_detached(token):
            if token is not None:
                det_parked.set()
                det_release.wait(timeout=5)
            return real_arm(token)

        monkeypatch.setattr(ej, "arm", parking_arm_detached)
        handle = _call(mcp, "hyperv_guest_run",
                       {"vm_name": "vm1", "command": "echo hi", "detach": True})
        assert handle.get("op_id"), (
            "hyperv_guest_run is in operations.DETACHABLE_TOOLS and must "
            f"return a detach handle; got: {handle!r}")
        assert det_parked.wait(timeout=5), (
            "the detached runner never reached evidencejournal.arm")
        with ej._RUNS_LOCK:
            live_det = ej._RUNS.get(det_id)
            if live_det is not None:
                live_det.state = "closing"
        det_release.set()
        deadline = time.monotonic() + 5
        det_line = None
        while time.monotonic() < deadline:
            det_line = next((r for r in _journal_lines(det_dir)
                             if r.get("tool") == "hyperv_guest_run"), None)
            if det_line is not None:
                break
            time.sleep(0.02)
        assert det_line is not None, (
            "the detached runner left no journal line for hyperv_guest_run")
        det_disp = det_line.get("dispatched")
        det_outcome = str(det_line.get("outcome") or "").lower()
        assert det_disp is True or "refus" in det_outcome, (
            "a DETACHED call whose body executed must never be recorded as "
            "undispatched (dispatched=True with its terminal outcome, or an "
            f"explicit refusal); got dispatched={det_disp!r} "
            f"outcome={det_outcome!r}")

        # ---- leg D: the task-capable route (borrowed e03 harness) ------
        from test_e03_tasks_bridge import _drive

        task_dir = tmp_path / "task-run"
        task_start = ej.start_run(str(task_dir), ["vm1"], agent="task-agent")
        assert task_start.get("ok") is True, task_start
        task_id = task_start["run_id"]
        task_parked = threading.Event()
        task_release = threading.Event()

        def parking_arm_task(token):
            if token is not None:
                task_parked.set()
                task_release.wait(timeout=5)
            return real_arm(token)

        monkeypatch.setattr(ej, "arm", parking_arm_task)

        async def scenario(session):
            return await session.call_tool(
                "hyperv_guest_run", {"vm_name": "vm1", "command": "echo hi"},
                allow_claimed=True)

        task_out: dict = {}

        def drive_task() -> None:
            try:
                task_out["result"] = _drive(
                    mod.get_mcp(), "task-agent", True, scenario)
            except BaseException as exc:  # diagnostics; asserted below
                task_out["error"] = repr(exc)

        driver = threading.Thread(target=drive_task, daemon=True)
        driver.start()
        try:
            assert task_parked.wait(timeout=10), (
                "the task-capable route never reached evidencejournal.arm")
            with ej._RUNS_LOCK:
                live_task = ej._RUNS.get(task_id)
                if live_task is not None:
                    live_task.state = "closing"
        finally:
            task_release.set()
        driver.join(timeout=15)
        assert not driver.is_alive(), "the task-capable driver did not finish"

        deadline = time.monotonic() + 5
        task_line = None
        while time.monotonic() < deadline:
            task_line = next((r for r in _journal_lines(task_dir)
                              if r.get("tool") == "hyperv_guest_run"), None)
            if task_line is not None:
                break
            time.sleep(0.02)
        assert task_line is not None, (
            "the tasks runner left no journal line for hyperv_guest_run; "
            f"driver: {task_out!r}")
        task_disp = task_line.get("dispatched")
        task_outcome = str(task_line.get("outcome") or "").lower()
        assert task_disp is True or "refus" in task_outcome, (
            "a TASK-ROUTE call whose body executed must never be recorded as "
            "undispatched (dispatched=True with its terminal outcome, or an "
            f"explicit refusal); got dispatched={task_disp!r} "
            f"outcome={task_outcome!r}")
    finally:
        importlib.reload(server_module)


# ---------------------------------------------------------------------------
# C3 - racing closes: one finalizer, same final result (AC3)
# ---------------------------------------------------------------------------

def test_c3_second_close_returns_same_final_result(tmp_path, monkeypatch):
    """AC3: two CONCURRENT closes of one run execute exactly one finalizer,
    both return ok with the same final result, and exactly one manifest is
    published.

    DISCRIMINATING: base has no close-once guard - it pops the run from _RUNS
    inside the first finalizer and never remembers the result - so a racing
    second close either returns {"ok": False, "error": "unknown run_id ..."}
    or runs a second finalizer and writes the manifest twice.

    Determinism (PC-10): both closers start on a barrier, and the finalizer's
    video/publication hook (evidencejournal._maybe_video, called exactly once
    per finalizer at base) is wrapped so the first finalizer waits up to 0.5 s
    for a second one. With the bug both arrive and the wrapper counts 2; with
    the fix only one finalizer runs, the wait expires, and the count is 1.
    Whichever way the base race falls (lost close or double finalize) at least
    one assertion below fails, so base is always RED.
    """
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "race-close"
    started = ej.start_run(str(run_dir), ["vm1"])
    assert started.get("ok") is True, started
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok)
    ej.finish(tok, {"ok": True})
    run_id = started["run_id"]

    finalizer_calls: list[int] = []
    pair = threading.Barrier(2)

    def counting_maybe_video(run):
        finalizer_calls.append(1)
        try:
            pair.wait(timeout=0.5)
        except threading.BrokenBarrierError:
            pass
        return None

    monkeypatch.setattr(ej, "_maybe_video", counting_maybe_video)

    start_barrier = threading.Barrier(2)
    results: list[dict] = []

    def closer() -> None:
        try:
            start_barrier.wait(timeout=5)
            results.append(ej.stop_run(run_id))
        except BaseException as exc:  # diagnostics; asserted on below
            results.append({"ok": False, "error": f"closer failed: {exc!r}"})

    threads = [threading.Thread(target=closer, daemon=True) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert not any(t.is_alive() for t in threads), (
        "a closer thread did not finish within the 10 s join timeout")

    assert len(results) == 2, results
    ok_results = [r for r in results if r.get("ok") is True]
    manifest = run_dir / "manifest.json"
    file_digest = (hashlib.sha256(manifest.read_bytes()).hexdigest()
                   if manifest.is_file() else None)
    assert len(ok_results) == 2, (
        "PC-10 concurrent close: both closes must return ok with the same "
        f"final result (or wait for the first); got: {results!r}")
    digests = {r.get("manifest_digest") or file_digest for r in ok_results}
    assert len(digests) == 1 and None not in digests, (
        "PC-10 concurrent close: both closes must report the SAME manifest "
        f"digest; got: {results!r} (file digest {file_digest})")
    assert len(finalizer_calls) == 1, (
        "PC-10 concurrent close: exactly one finalizer must execute; the "
        f"publication hook ran {len(finalizer_calls)} time(s)")

    manifests = [p for p in run_dir.rglob("*")
                 if p.is_file() and p.name.startswith("manifest")]
    assert len(manifests) == 1, (
        "PC-10 concurrent close: exactly one manifest shall be published; "
        f"got {[str(p) for p in manifests]}")


# ---------------------------------------------------------------------------
# C8 - journal append failure (AC8)
# ---------------------------------------------------------------------------

def test_c8_journal_append_failure_not_certified(tmp_path, monkeypatch):
    """AC8: when a journal append fails, the failure is recorded (in the close
    result and durably under the verifier root), the run is NOT certified
    complete, and the application action is never re-run.

    Driven through the REAL MCP dispatch path (PC-10): the server is booted,
    the run is opened with hyperv_evidence_run_start, a mutating console tool
    is called while its journal path has been turned into a directory (a real
    OSError on append - no mock of the append itself), and the close goes
    through hyperv_evidence_run_stop. The only seam is the _Run.journal_path
    field of the live registry entry.

    The no-replay leg is a BODY-SIDE witness: console.press_key is wrapped so
    the counter increments only when the real tool body leg runs. It asserts
    exactly one body execution for the call and no re-entry on a retry.

    DISCRIMINATING: base swallows the OSError (JournalToken.finish's
    `except OSError: pass`) and stop_run then writes a manifest and returns
    ok=True, certifying the run complete with the failed line missing.
    """
    mod = _boot(tmp_path)
    try:
        _stub_ps(monkeypatch)
        real_press = console.press_key
        body_calls: list[int] = []

        def counting_press(*a, **k):
            body_calls.append(1)
            return real_press(*a, **k)

        monkeypatch.setattr(console, "press_key", counting_press)
        mcp = mod.get_mcp()
        run_dir = tmp_path / "append-fail"
        start = _call(mcp, "hyperv_evidence_run_start",
                      {"run_dir": str(run_dir), "vms": ["vm1"]})
        assert start.get("ok") is True, start
        run_id = start["run_id"]

        with ej._RUNS_LOCK:
            run = ej._RUNS[run_id]
        journal_path = run.journal_path       # _Run field seam
        journal_path.unlink(missing_ok=True)
        journal_path.mkdir()                  # appends now raise OSError

        try:
            _call(mcp, "hyperv_console_press_key",
                  {"vm_name": "vm1", "key": "enter"})
        except Exception:  # the tool envelope may fail; the body leg is counted
            pass

        try:
            stopped = _call(mcp, "hyperv_evidence_run_stop", {"run_id": run_id})
        except Exception as exc:  # a raise is a non-certification but noise
            stopped = {"ok": False, "error": f"run_stop raised: {exc!r}"}
        assert stopped.get("ok") is not True, (
            "stop must not certify the run complete after a journal append "
            f"failure; got: {stopped!r}")
        lowered = json.dumps(stopped).lower()
        assert any(w in lowered for w in ("journal", "append", "fail", "error")), (
            "the journal append failure must be recorded in the close result; "
            f"got: {stopped!r}")

        # The failure must also be durable OUTSIDE the run directory (the
        # verifier root), naming the failed event.
        run_root = run_dir.resolve()
        external: list[Path] = []
        for p in tmp_path.rglob("*"):
            if not p.is_file() or run_root in p.resolve().parents:
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            if ("hyperv_console_press_key" in text
                    and re.search(r"fail|error|append", text, re.I)):
                external.append(p)
        assert external, (
            "a journal append failure must leave a durable failure record "
            "OUTSIDE the run directory (under the verifier root) naming the "
            "event; none was found")

        assert len(body_calls) == 1, (
            "the body-side witness (console.press_key wrapper) must see exactly "
            f"one execution; it saw {len(body_calls)}")
        retry = _call(mcp, "hyperv_evidence_run_stop", {"run_id": run_id})
        assert len(body_calls) == 1, (
            "a retry after the failed close must not re-enter the tool body; "
            f"the body leg ran {len(body_calls)} times (retry: {retry!r})")
    finally:
        importlib.reload(server_module)


# ---------------------------------------------------------------------------
# C9 - a run dir holding ANY previous artifact is refused (AC9)
# ---------------------------------------------------------------------------

def test_c9_start_refuses_dir_with_previous_artifact(tmp_path):
    """AC9: a start on a directory containing any previous artifact (journal,
    frames, markers, manifest or video) is refused before the new run is
    created.

    DISCRIMINATING: base's reuse probe only looks for manifest.json and
    evidence.mp4 (evidencejournal.start_run), so a directory holding just a
    previous journal.jsonl, a frames directory, or markers.json is silently
    reused - the new run's stop manifest would then certify the previous
    run's files as this run's evidence.

    Placement note: the dispatch grouped the durability family as C1/C2/C3/C8
    and did not name C9 anywhere; it lives here because it is the same
    run-root durability surface. Grouping gap reported to the lead.
    """
    cfg = _cfg(tmp_path)
    _install(cfg)

    def _journal(p: Path) -> None:
        p.write_text('{"tool": "hyperv_console_press_key"}\n', encoding="utf-8")

    cases = [
        ("journal.jsonl", _journal),
        ("frames", lambda p: p.mkdir()),
        ("markers.json", lambda p: p.write_text("{}", encoding="utf-8")),
    ]
    for name, make in cases:
        run_dir = tmp_path / f"previous-{name.replace('.', '-')}"
        run_dir.mkdir()
        make(run_dir / name)
        out = ej.start_run(str(run_dir), ["vm1"])
        assert out.get("ok") is False, (
            "start_run must refuse a run dir holding a previous run's "
            f"{name} artifact; it accepted it: {out!r}")
        assert out.get("error_class") == "invalid", out
        assert name in str(out.get("error", "")), (
            "the refusal must name the offending artifact; "
            f"got: {out.get('error', '')!r}")
