"""Regression coverage for the PR #190 feedback findings.

These checks execute the generated PowerShell under Windows PowerShell 5.1 with
a value-recording WMI stub. They are deliberately separate from the byte-frozen
issue-79 red checkpoint file: that file must not be edited, and its stub records
only argument names.
"""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
import uuid
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from hyperv_mcp import console, pswindows, vmident

PS = shutil.which("powershell.exe") or shutil.which("pwsh")
_REAL_RUN_PS = pswindows.run_ps


class _PSHarness:
    def __init__(
        self,
        tmp_path: Path,
        *,
        guid: str,
        syn_present: int,
        ps2_present: int,
        syn_enabled: int | None = 2,
        syn_rc: int = 0,
        ps2_rc: int = 0,
        syn_query_error: bool = False,
        method_sleep_s: int = 0,
        subprocess_timeout_s: float = 30.0,
        real_runner: bool = False,
    ):
        self.tmp_path = tmp_path
        self.guid = guid
        self.subprocess_timeout_s = subprocess_timeout_s
        self.real_runner = real_runner
        self.runner_timeouts: list[float] = []
        self.env = {
            "SYN_PRESENT": str(syn_present),
            "PS2_PRESENT": str(ps2_present),
            "SYN_ENABLED": "NULL" if syn_enabled is None else str(syn_enabled),
            "SYN_RC": str(syn_rc),
            "PS2_RC": str(ps2_rc),
            "SYN_QUERY_ERROR": "1" if syn_query_error else "0",
            "METHOD_SLEEP": str(method_sleep_s),
            "EXPECT_GUID": guid,
        }
        self.log = tmp_path / "wmi_calls.log"
        self.query_log = tmp_path / "wmi_queries.log"
        self.log.parent.mkdir(parents=True, exist_ok=True)
        self.spawns = 0
        self.scripts: list[str] = []

    def child_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env.update(self.env)
        env["CALL_LOG"] = str(self.log)
        env["QUERY_LOG"] = str(self.query_log)
        return env

    def __call__(self, script: str, timeout_s: float | None = None, stdin_b64: str | None = None):
        assert PS, "Windows PowerShell is required for PR #190 feedback checks"
        self.spawns += 1
        self.scripts.append(script)
        preamble = "\n".join([
            "function Get-CimInstance {",
            "  [CmdletBinding()]",
            "  param([string]$Namespace,[string]$ClassName,[string]$Filter)",
            "  Add-Content -LiteralPath $env:QUERY_LOG -Value ($ClassName + '|' + $Filter)",
            "  switch ($ClassName) {",
            "    'Msvm_ComputerSystem' { [pscustomobject]@{ OnTimeInMilliseconds = 0; EnabledState = 2 } }",
            "    'Msvm_SyntheticMouse' {",
            "      if ($Filter -ne (\"SystemName='\" + $env:EXPECT_GUID + \"'\")) {",
            "        throw ('unscoped synthetic mouse query: ' + $Filter)",
            "      }",
            "      if ($env:SYN_QUERY_ERROR -eq '1') { Write-Error 'synthetic mouse query failed' }",
            "      if ($env:SYN_PRESENT -eq '1') {",
            "        $en = if ($env:SYN_ENABLED -eq 'NULL') { $null } else { [int]$env:SYN_ENABLED }",
            "        [pscustomobject]@{ EnabledState = $en; __kind = 'synthetic' }",
            "      }",
            "    }",
            "    'Msvm_Ps2Mouse' {",
            "      if ($Filter -ne (\"SystemName='\" + $env:EXPECT_GUID + \"'\")) {",
            "        throw ('unscoped ps2 mouse query: ' + $Filter)",
            "      }",
            "      if ($env:PS2_PRESENT -eq '1') {",
            "        [pscustomobject]@{ EnabledState = 2; __kind = 'ps2' }",
            "      }",
            "    }",
            "    default { $null }",
            "  }",
            "}",
            "function Get-CimAssociatedInstance {",
            "  param($InputObject,[string]$ResultClassName)",
            "  if ($ResultClassName -eq 'Msvm_VideoHead') {",
            "    [pscustomobject]@{ CurrentHorizontalResolution = 1024; "
            "CurrentVerticalResolution = 768; __kind = 'head' }",
            "  }",
            "}",
            "function Invoke-CimMethod {",
            "  [CmdletBinding()]",
            "  param($InputObject,[string]$MethodName,$Arguments)",
            "  $kind = if ($InputObject -and $InputObject.__kind) { $InputObject.__kind } else { 'unknown' }",
            "  $argValues = if ($Arguments) {",
            "    ($Arguments.GetEnumerator() | Sort-Object Name | "
            "ForEach-Object { $_.Name + '=' + $_.Value }) -join ','",
            "  } else { '' }",
            "  Add-Content -LiteralPath $env:CALL_LOG -Value ($kind + '|' + $MethodName + '|' + $argValues)",
            "  if ($env:METHOD_SLEEP -ne '0') { Start-Sleep -Seconds ([int]$env:METHOD_SLEEP) }",
            "  $rc = if ($kind -eq 'synthetic') { [int]$env:SYN_RC } else { [int]$env:PS2_RC }",
            "  [pscustomobject]@{ ReturnValue = $rc }",
            "}",
            "$vmTarget = '" + self.guid + "'",
        ])
        full = preamble + "\n" + script
        if self.real_runner:
            # Exercise the production job-object kill and bounded drain. Cap
            # the caller's deadline (90 s in _mouse_op) to the fixture budget;
            # startup and selection fit inside it, then the stub sleep times out.
            effective_timeout = (
                self.subprocess_timeout_s
                if timeout_s is None
                else min(timeout_s, self.subprocess_timeout_s)
            )
            self.runner_timeouts.append(effective_timeout)
            return _REAL_RUN_PS(
                full, timeout_s=effective_timeout, stdin_b64=stdin_b64
            )
        enc = base64.b64encode(full.encode("utf-16le")).decode("ascii")
        env = os.environ.copy()
        env.update(self.env)
        env["CALL_LOG"] = str(self.log)
        env["QUERY_LOG"] = str(self.query_log)
        try:
            proc = subprocess.run(
                [PS, "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=self.subprocess_timeout_s, env=env,
            )
            return pswindows.PSResult(
                stdout=proc.stdout,
                stderr=pswindows._decode_clixml(proc.stderr),
                returncode=proc.returncode,
            )
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            err = exc.stderr or ""
            if isinstance(err, bytes):
                err = err.decode("utf-8", "replace")
            return pswindows.PSResult(
                stdout=out,
                stderr=pswindows._decode_clixml(err),
                returncode=None,
                timed_out=True,
            )

    def calls(self) -> list[tuple[str, str, str]]:
        if not self.log.exists():
            return []
        return [tuple(line.split("|", 2)) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def queries(self) -> list[tuple[str, str]]:
        if not self.query_log.exists():
            return []
        return [tuple(line.split("|", 1)) for line in self.query_log.read_text(encoding="utf-8").splitlines()]


@contextmanager
def _restore_ps_globals_on_exit():
    names = ("_ps_path", "_config", "_redact", "_PS_POOL_STATE", "child_env")
    saved = {name: getattr(pswindows, name) for name in names}
    try:
        yield
    finally:
        for name, value in saved.items():
            setattr(pswindows, name, value)


def _install(
    monkeypatch, tmp_path: Path, cfg=None, real_runner: bool = False, **kw
) -> _PSHarness:
    guid = str(uuid.uuid4())
    name = "feedback-" + guid[:8]
    harness = _PSHarness(
        tmp_path, guid=guid, real_runner=real_runner, **kw
    )
    if real_runner:
        from dataclasses import replace

        from hyperv_mcp.config import Config

        cfg = cfg or Config(unrestricted=True)
        monkeypatch.setattr(pswindows, "_ps_path", PS)
        monkeypatch.setattr(
            pswindows,
            "_config",
            replace(cfg, ps_slot_dir=str(tmp_path / "ps-slots")),
        )
        monkeypatch.setattr(pswindows, "_redact", lambda text: text)
        monkeypatch.setattr(
            pswindows,
            "_PS_POOL_STATE",
            SimpleNamespace(warned=set(), marker_written=False),
        )
        monkeypatch.setattr(pswindows, "child_env", harness.child_env)
    ref = vmident.VMRef(id=guid, name=name)
    monkeypatch.setattr(pswindows, "run_ps", harness)
    monkeypatch.setattr(
        console, "_vm_prelude",
        lambda cfg, vm_name, vm_id, timing, guarded=False: (
            f"$vmTarget = '{guid}'\n", ref),
    )
    return harness


def test_feedback_button_values_and_ps2_filter(monkeypatch, tmp_path, unrestricted_cfg):
    for is_down, expected in ((True, "True"), (False, "False")):
        harness = _install(
            monkeypatch, tmp_path / f"button-{expected}",
            syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
        )
        out = console.mouse_button(unrestricted_cfg, "vm1", 2, is_down)
        assert out["ok"] is True and out["mouse_device"] == "ps2"
        assert harness.calls() == [
            ("ps2", "SetButtonState", f"ButtonIndex=2,ButtonState={expected}")]
        mouse_queries = [
            q for q in harness.queries() if q[0] in ("Msvm_SyntheticMouse", "Msvm_Ps2Mouse")]
        assert mouse_queries
        assert all(q[1] == f"SystemName='{harness.guid}'" for q in mouse_queries)


def test_feedback_scroll_delta_values(monkeypatch, tmp_path, unrestricted_cfg):
    for delta in (-128, 0, 127):
        harness = _install(
            monkeypatch, tmp_path / f"single-{delta}",
            syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
        )
        out = console.scroll(unrestricted_cfg, "vm1", delta)
        assert out["ok"] is True
        assert harness.calls() == [
            ("ps2", "SetScrollPosition", f"ScrollPositionDelta={delta}")]

    harness = _install(
        monkeypatch, tmp_path / "sequence-deltas",
        syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", [
        {"action": "scroll", "delta": -128},
        {"action": "scroll", "delta": 0},
        {"action": "scroll", "delta": 127},
    ])
    assert out["ok"] is True and all(s.get("ok") for s in out["steps"])
    assert harness.calls() == [
        ("ps2", "SetScrollPosition", "ScrollPositionDelta=-128"),
        ("ps2", "SetScrollPosition", "ScrollPositionDelta=0"),
        ("ps2", "SetScrollPosition", "ScrollPositionDelta=127"),
    ]


def test_feedback_sequence_ps2_button_values(monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path,
        syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", [
        {"action": "mouse_button", "button": 2, "is_down": True},
        {"action": "mouse_button", "button": 2, "is_down": False},
    ])
    assert out["ok"] is True and all(s.get("ok") for s in out["steps"])
    assert harness.calls() == [
        ("ps2", "SetButtonState", "ButtonIndex=2,ButtonState=True"),
        ("ps2", "SetButtonState", "ButtonIndex=2,ButtonState=False"),
    ]


def test_feedback_sequence_absent_ps2(monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path, syn_present=0, ps2_present=1, syn_rc=0, ps2_rc=0)
    out = console.run_sequence(unrestricted_cfg, "vm1", [
        {"action": "mouse_button", "button": 1, "is_down": True},
        {"action": "scroll", "delta": 1},
        {"action": "click"},
    ])
    assert out["ok"] is True and all(s.get("ok") for s in out["steps"])
    assert out["mouse_device"] == "ps2"
    assert out["mouse_fallback_reason"] == "synthetic_absent"
    assert out["synthetic_return_value"] is None
    assert harness.calls() == [
        ("ps2", "SetButtonState", "ButtonIndex=1,ButtonState=True"),
        ("ps2", "SetScrollPosition", "ScrollPositionDelta=1"),
        ("ps2", "ClickButton", "ButtonIndex=1"),
    ]


def test_feedback_synthetic_disclosure_success_and_failure(monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path / "single-success",
        syn_present=1, syn_enabled=2, ps2_present=1, syn_rc=0, ps2_rc=0,
    )
    out = console.mouse_button(unrestricted_cfg, "vm1", 1, True)
    assert out["mouse_device"] == "synthetic"
    assert out["mouse_fallback_reason"] is None
    assert out["synthetic_return_value"] == 0
    assert harness.calls() == [
        ("synthetic", "SetButtonState", "ButtonIndex=1,IsDown=True")]

    steps = [
        {"action": "mouse_button", "button": 1, "is_down": True},
        {"action": "scroll", "delta": 1},
        {"action": "click"},
    ]
    harness = _install(
        monkeypatch, tmp_path / "seq-success",
        syn_present=1, syn_enabled=2, ps2_present=1, syn_rc=0, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", steps)
    assert out["ok"] is True and all(s.get("ok") for s in out["steps"])
    assert out["mouse_device"] == "synthetic"
    assert out["mouse_fallback_reason"] is None
    assert out["synthetic_return_value"] == 0

    harness = _install(
        monkeypatch, tmp_path / "seq-failure",
        syn_present=1, syn_enabled=2, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", steps)
    assert out["steps"][0].get("ok") is False
    assert "ReturnValue=32768" in out["steps"][0].get("error", "")
    assert out["steps"][1].get("skipped") is True
    assert out["steps"][2].get("skipped") is True
    assert out["mouse_device"] == "synthetic"
    assert out["mouse_fallback_reason"] is None
    assert out["synthetic_return_value"] is None
    assert harness.calls() == [
        ("synthetic", "SetButtonState", "ButtonIndex=1,IsDown=True")]


def test_feedback_synthetic_sequence_skips_mouse_after_earlier_failure(
        monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path,
        syn_present=1, syn_enabled=2, ps2_present=1, syn_rc=0, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", [
        {"action": "wait_frame_stable", "stable_ms": 500, "timeout_s": 5,
         "interval_ms": 100, "baseline_hash": "ab" * 32},
        {"action": "mouse_button", "button": 1, "is_down": True},
    ])
    assert out["steps"][0].get("ok") is False
    assert out["steps"][1].get("skipped") is True
    assert out["mouse_device"] == "synthetic"
    assert out["synthetic_return_value"] is None
    assert not any(call[0] == "synthetic" for call in harness.calls())


def test_feedback_sequence_ps2_bad_scroll_preflight(monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path,
        syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", [
        {"action": "mouse_button", "button": 1, "is_down": True},
        {"action": "scroll", "delta": 128},
        {"action": "mouse_button", "button": 1, "is_down": False},
    ])
    assert harness.spawns == 1
    assert harness.calls() == []
    assert out["steps"][0].get("skipped") is True
    assert out["steps"][1].get("ok") is False
    assert "PS/2 scroll delta" in out["steps"][1].get("error", "")
    assert out["steps"][2].get("skipped") is True
    assert console.input_idle_s(vm_id=harness.guid) is None


def test_feedback_synthetic_large_scroll_not_preflight_refused(
        monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path,
        syn_present=1, syn_enabled=2, ps2_present=1, syn_rc=0, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", [
        {"action": "mouse_button", "button": 1, "is_down": True},
        {"action": "scroll", "delta": 128},
        {"action": "scroll", "delta": 1},
    ])
    assert out["ok"] is True and all(s.get("ok") for s in out["steps"])
    assert out["mouse_device"] == "synthetic"
    assert out["synthetic_return_value"] == 0
    assert harness.calls() == [
        ("synthetic", "SetButtonState", "ButtonIndex=1,IsDown=True"),
        ("synthetic", "SetScrollPosition", "ScrollPositionDelta=128"),
        ("synthetic", "SetScrollPosition", "ScrollPositionDelta=1"),
    ]


def test_feedback_positional_state3_refusal_message(monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path / "state3",
        syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    for op in (
        lambda: console.mouse_move(unrestricted_cfg, "vm1", 10, 10),
        lambda: console.click(unrestricted_cfg, "vm1", 10, 10),
    ):
        with pytest.raises(console.ConsoleError) as exc:
            op()
        message = str(exc.value)
        assert "no synthetic mouse" in message
        assert "usable by this guest" in message
        assert "associated with the VM" not in message
    assert harness.spawns == 2 and harness.calls() == []

    harness = _install(
        monkeypatch, tmp_path / "absent",
        syn_present=0, ps2_present=1, syn_rc=0, ps2_rc=0,
    )
    with pytest.raises(console.ConsoleError) as exc:
        console.mouse_move(unrestricted_cfg, "vm1", 10, 10)
    assert "no synthetic mouse device associated with the VM" in str(exc.value)
    assert harness.calls() == []


def test_feedback_sequence_positional_messages(monkeypatch, tmp_path, unrestricted_cfg):
    for label, syn_present, syn_enabled, expected in (
        ("absent", 0, 2, "no synthetic mouse device associated with the VM"),
        ("state3", 1, 3, "no synthetic mouse device usable by this guest"),
    ):
        harness = _install(
            monkeypatch, tmp_path / label,
            syn_present=syn_present, syn_enabled=syn_enabled, ps2_present=1,
            syn_rc=0 if label == "absent" else 32768, ps2_rc=0,
        )
        with pytest.raises(console.ConsoleError) as exc:
            console.run_sequence(unrestricted_cfg, "vm1", [
                {"action": "mouse_button", "button": 1, "is_down": True},
                {"action": "mouse_move", "x": 10, "y": 10},
            ])
        message = str(exc.value)
        assert expected in message
        if label == "state3":
            assert "associated with the VM" not in message
        assert harness.calls() == []


def test_feedback_single_refusal_does_not_bump_ledger(monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path,
        syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    assert console.input_idle_s(vm_id=harness.guid) is None
    with pytest.raises(console.ConsoleError, match="PS/2 scroll delta"):
        console.scroll(unrestricted_cfg, "vm1", 128)
    assert harness.calls() == []
    assert console.input_idle_s(vm_id=harness.guid) is None

    out = console.scroll(unrestricted_cfg, "vm1", 1)
    assert out["ok"] is True
    assert console.input_idle_s(vm_id=harness.guid) is not None


def test_feedback_query_error_fails_closed(monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path,
        syn_present=0, ps2_present=1, syn_query_error=True, ps2_rc=0,
    )
    with pytest.raises(console.ConsoleError, match="synthetic mouse query failed"):
        console.scroll(unrestricted_cfg, "vm1", 1)
    assert harness.calls() == []
    script = harness.scripts[0]
    query_lines = [line for line in script.splitlines()
                   if "Get-CimInstance" in line and ("SyntheticMouse" in line or "Ps2Mouse" in line)]
    assert any("SyntheticMouse" in line for line in query_lines)
    assert any("Ps2Mouse" in line for line in query_lines)
    assert all("-EA Stop" in line for line in query_lines)


def test_feedback_synthetic_failure_names_device(monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path,
        syn_present=1, syn_enabled=2, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    with pytest.raises(console.ConsoleError, match=r"ReturnValue=32768.*device=synthetic"):
        console.mouse_button(unrestricted_cfg, "vm1", 1, True)
    assert harness.calls() == [
        ("synthetic", "SetButtonState", "ButtonIndex=1,IsDown=True")]


def test_feedback_ps2_failure_names_device(monkeypatch, tmp_path, unrestricted_cfg):
    harness = _install(
        monkeypatch, tmp_path,
        syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=32768,
    )
    with pytest.raises(console.ConsoleError, match=r"ReturnValue=32768.*device=ps2"):
        console.scroll(unrestricted_cfg, "vm1", 1)
    assert harness.calls() == [
        ("ps2", "SetScrollPosition", "ScrollPositionDelta=1")]


def test_feedback_timeout_after_selection_names_device(monkeypatch, tmp_path, unrestricted_cfg):
    with _restore_ps_globals_on_exit():
        harness = _install(
            monkeypatch, tmp_path, cfg=unrestricted_cfg, real_runner=True,
            syn_present=0, ps2_present=1, syn_rc=0, ps2_rc=0,
            method_sleep_s=30, subprocess_timeout_s=10.0,
        )
        with pytest.raises(console.ConsoleError, match=r"timed out.*device=ps2"):
            console.mouse_button(unrestricted_cfg, "vm1", 1, True)
        assert harness.calls() == [
            ("ps2", "SetButtonState", "ButtonIndex=1,ButtonState=True")]
        assert harness.runner_timeouts == [10.0]
