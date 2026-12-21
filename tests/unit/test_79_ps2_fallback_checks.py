"""Issue #79 checks: select PS/2 before dispatch when the synthetic mouse is unsupported.

These checks execute the generated PowerShell under real Windows PowerShell 5.1
with stubbed WMI cmdlets/functions. The stub records each Invoke-CimMethod call
(device class, method, argument names) so the checks observe the selected
device and arguments rather than trusting generated-source substrings.

The independent check-author lane did not return a file in time; the
orchestrator authored these checks before any production edit, and the plan
critic independently replays them (delegation limitation disclosed in trace).
"""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from hyperv_mcp import console, pswindows, vmident
from hyperv_mcp.config import Config

GUID = "11111111-1111-4111-8111-111111111111"
PS = shutil.which("powershell.exe") or shutil.which("pwsh")


class _PSHarness:
    def __init__(self, tmp_path: Path, *, syn_present: int, ps2_present: int,
                 syn_enabled: int | None = 2, syn_rc: int = 0, ps2_rc: int = 0):
        self.tmp_path = tmp_path
        self.env = {
            "SYN_PRESENT": str(syn_present),
            "PS2_PRESENT": str(ps2_present),
            "SYN_ENABLED": "NULL" if syn_enabled is None else str(syn_enabled),
            "SYN_RC": str(syn_rc),
            "PS2_RC": str(ps2_rc),
        }
        self.log = tmp_path / "wmi_calls.log"
        self.log.parent.mkdir(parents=True, exist_ok=True)
        self.spawns = 0

    def __call__(self, script: str, timeout_s: float | None = None, stdin_b64: str | None = None):
        assert PS, "Windows PowerShell is required for issue-79 checks"
        self.spawns += 1
        preamble = "\n".join([
            "function Get-CimInstance {",
            "  param([string]$Namespace,[string]$ClassName,[string]$Filter)",
            "  switch ($ClassName) {",
            "    'Msvm_ComputerSystem' { [pscustomobject]@{ OnTimeInMilliseconds = 0; EnabledState = 2 } }",
            "    'Msvm_SyntheticMouse' { if ($env:SYN_PRESENT -eq '1') {",
            "      $en = if ($env:SYN_ENABLED -eq 'NULL') { $null } else { [int]$env:SYN_ENABLED }",
            "      [pscustomobject]@{ EnabledState = $en; __kind = 'synthetic' }",
            "    } }",
            "    'Msvm_Ps2Mouse' { if ($env:PS2_PRESENT -eq '1') { [pscustomobject]@{ EnabledState = 2; __kind = 'ps2' } } }",
            "    default { $null }",
            "  }",
            "}",
            "function Get-CimAssociatedInstance {",
            "  param($InputObject,[string]$ResultClassName)",
            "  if ($ResultClassName -eq 'Msvm_VideoHead') {",
            "    [pscustomobject]@{ CurrentHorizontalResolution = 1024; CurrentVerticalResolution = 768; __kind = 'head' }",
            "  }",
            "}",
            "function Invoke-CimMethod {",
            "  param($InputObject,[string]$MethodName,$Arguments,[System.Management.Automation.ActionPreference]$ErrorAction)",
            "  $kind = if ($InputObject -and $InputObject.__kind) { $InputObject.__kind } else { 'unknown' }",
            "  $argNames = if ($Arguments) { ($Arguments.Keys | Sort-Object) -join ',' } else { '' }",
            "  Add-Content -LiteralPath $env:CALL_LOG -Value ($kind + '|' + $MethodName + '|' + $argNames)",
            "  $rc = if ($kind -eq 'synthetic') { [int]$env:SYN_RC } else { [int]$env:PS2_RC }",
            "  [pscustomobject]@{ ReturnValue = $rc }",
            "}",
            "$vmTarget = '" + GUID + "'",
        ])
        full = preamble + "\n" + script
        enc = base64.b64encode(full.encode("utf-16le")).decode("ascii")
        env = os.environ.copy()
        env.update(self.env)
        env["CALL_LOG"] = str(self.log)
        proc = subprocess.run(
            [PS, "-NoProfile", "-NonInteractive", "-EncodedCommand", enc],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=30, env=env,
        )
        return pswindows.PSResult(
            stdout=proc.stdout,
            stderr=pswindows._decode_clixml(proc.stderr),
            returncode=proc.returncode,
        )

    def calls(self) -> list[tuple[str, str, str]]:
        if not self.log.exists():
            return []
        return [tuple(line.split("|", 2)) for line in self.log.read_text(encoding="utf-8").splitlines()]


def _install(monkeypatch, tmp_path: Path, **kw) -> _PSHarness:
    harness = _PSHarness(tmp_path, **kw)
    ref = vmident.VMRef(id=GUID, name="vm1")
    monkeypatch.setattr(pswindows, "run_ps", harness)
    monkeypatch.setattr(
        console, "_vm_prelude",
        lambda cfg, vm_name, vm_id, timing, guarded=False: (f"$vmTarget = '{GUID}'\n", ref),
    )
    return harness


def test_C1_absence_selects_ps2_with_disclosure(monkeypatch, tmp_path, unrestricted_cfg):
    """AC1: synthetic absent + PS/2 present -> PS/2, one process, disclosed."""
    for op, expected in (
        (lambda: console.mouse_button(unrestricted_cfg, "vm1", 1, True),
         ("ps2", "SetButtonState", "ButtonIndex,ButtonState")),
        (lambda: console.scroll(unrestricted_cfg, "vm1", 1),
         ("ps2", "SetScrollPosition", "ScrollPositionDelta")),
        (lambda: console.click(unrestricted_cfg, "vm1"),
         ("ps2", "ClickButton", "ButtonIndex")),
    ):
        harness = _install(monkeypatch, tmp_path / expected[1], syn_present=0, ps2_present=1)
        out = op()
        assert out["ok"] is True
        assert out["mouse_device"] == "ps2"  # AC1: selected device must be disclosed
        assert out["mouse_fallback_reason"] == "synthetic_absent"
        assert out["synthetic_return_value"] is None
        assert harness.spawns == 1
        assert harness.calls() == [expected]


def test_C2_positional_never_uses_ps2(monkeypatch, tmp_path, unrestricted_cfg):
    """AC2: positional mouse ops refuse without synthetic, never call PS/2."""
    for op in (
        lambda: console.mouse_move(unrestricted_cfg, "vm1", 10, 10),
        lambda: console.click(unrestricted_cfg, "vm1", 10, 10),
    ):
        harness = _install(monkeypatch, tmp_path / "positional", syn_present=0, ps2_present=1)
        with pytest.raises(console.ConsoleError, match="no synthetic mouse"):
            op()
        assert harness.spawns == 1
        assert harness.calls() == []


def test_C3_disabled_synthetic_routes_all_nonpositional_to_ps2(monkeypatch, tmp_path, unrestricted_cfg):
    """AC3: EnabledState=3 -> PS/2 for button/scroll/click-here, no synthetic call."""
    for op, expected in (
        (lambda: console.mouse_button(unrestricted_cfg, "vm1", 1, True),
         ("ps2", "SetButtonState", "ButtonIndex,ButtonState")),
        (lambda: console.scroll(unrestricted_cfg, "vm1", 1),
         ("ps2", "SetScrollPosition", "ScrollPositionDelta")),
        (lambda: console.click(unrestricted_cfg, "vm1"),
         ("ps2", "ClickButton", "ButtonIndex")),
    ):
        harness = _install(
            monkeypatch, tmp_path / expected[1],
            syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
        )
        out = op()
        assert out["ok"] is True, f"AC3: {expected[1]} must succeed through PS/2"
        assert out["mouse_device"] == "ps2", f"AC3: {out!r}"
        assert out["mouse_fallback_reason"] == "synthetic_disabled"
        assert out["synthetic_return_value"] is None
        assert harness.spawns == 1
        assert harness.calls() == [expected], f"AC3: must dispatch PS/2 only; got {harness.calls()!r}"


def test_C4_enabled_synthetic_is_never_replayed(monkeypatch, tmp_path, unrestricted_cfg):
    """AC4: EnabledState=2 keeps synthetic on every caller; 32768 is not replayed."""
    single = (
        (lambda: console.mouse_button(unrestricted_cfg, "vm1", 1, True),
         "SetButtonState", "ButtonIndex,IsDown"),
        (lambda: console.scroll(unrestricted_cfg, "vm1", 1),
         "SetScrollPosition", "ScrollPositionDelta"),
        (lambda: console.click(unrestricted_cfg, "vm1"),
         "ClickButton", "ButtonIndex"),
    )
    for i, (op, method, args) in enumerate(single):
        harness = _install(
            monkeypatch, tmp_path / f"ok-{i}-{method}",
            syn_present=1, syn_enabled=2, ps2_present=1, syn_rc=0, ps2_rc=0,
        )
        out = op()
        assert out["ok"] is True
        assert harness.spawns == 1
        assert harness.calls() == [("synthetic", method, args)]

        harness = _install(
            monkeypatch, tmp_path / f"fail-{i}-{method}",
            syn_present=1, syn_enabled=2, ps2_present=1, syn_rc=32768, ps2_rc=0,
        )
        with pytest.raises(console.ConsoleError, match="ReturnValue=32768"):
            op()
        assert harness.spawns == 1
        assert harness.calls() == [("synthetic", method, args)]

    steps = [
        {"action": "mouse_button", "button": 1, "is_down": True},
        {"action": "scroll", "delta": 1},
        {"action": "click"},
    ]
    expected = [
        ("synthetic", "SetButtonState", "ButtonIndex,IsDown"),
        ("synthetic", "SetScrollPosition", "ScrollPositionDelta"),
        ("synthetic", "ClickButton", "ButtonIndex"),
    ]
    harness = _install(
        monkeypatch, tmp_path / "seq-ok",
        syn_present=1, syn_enabled=2, ps2_present=1, syn_rc=0, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", steps)
    assert out["ok"] is True and all(s.get("ok") for s in out["steps"])
    assert harness.spawns == 1 and harness.calls() == expected

    harness = _install(
        monkeypatch, tmp_path / "seq-fail",
        syn_present=1, syn_enabled=2, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", steps)
    assert out["steps"][0].get("ok") is False
    assert "ReturnValue=32768" in out["steps"][0].get("error", "")
    assert harness.spawns == 1
    assert harness.calls() == [("synthetic", "SetButtonState", "ButtonIndex,IsDown")]


def test_C5_disabled_without_ps2_refuses_before_dispatch(monkeypatch, tmp_path, unrestricted_cfg):
    """AC5: disabled synthetic without PS/2, or unknown EnabledState, fails closed."""
    harness = _install(
        monkeypatch, tmp_path / "single-disabled",
        syn_present=1, syn_enabled=3, ps2_present=0, syn_rc=32768,
    )
    with pytest.raises(console.ConsoleError, match="no usable mouse device"):
        console.mouse_button(unrestricted_cfg, "vm1", 1, True)
    assert harness.spawns == 1 and harness.calls() == []

    harness = _install(
        monkeypatch, tmp_path / "seq-disabled",
        syn_present=1, syn_enabled=3, ps2_present=0, syn_rc=32768,
    )
    with pytest.raises(console.ConsoleError, match="no usable mouse device"):
        console.run_sequence(unrestricted_cfg, "vm1", [
            {"action": "mouse_button", "button": 1, "is_down": True},
        ])
    assert harness.spawns == 1 and harness.calls() == []

    for idx, state in enumerate((None, 0, 1)):
        harness = _install(
            monkeypatch, tmp_path / f"unknown-single-{idx}",
            syn_present=1, syn_enabled=state, ps2_present=1, syn_rc=0, ps2_rc=0,
        )
        with pytest.raises(console.ConsoleError, match="unexpected Msvm_SyntheticMouse EnabledState"):
            console.mouse_button(unrestricted_cfg, "vm1", 1, True)
        assert harness.spawns == 1 and harness.calls() == []

        harness = _install(
            monkeypatch, tmp_path / f"unknown-seq-{idx}",
            syn_present=1, syn_enabled=state, ps2_present=1, syn_rc=0, ps2_rc=0,
        )
        with pytest.raises(console.ConsoleError, match="unexpected Msvm_SyntheticMouse EnabledState"):
            console.run_sequence(unrestricted_cfg, "vm1", [
                {"action": "scroll", "delta": 1},
            ])
        assert harness.spawns == 1 and harness.calls() == []


def test_C6_ps2_scroll_rejects_out_of_sint8_range(monkeypatch, tmp_path, unrestricted_cfg):
    """AC6: PS/2 scroll guards sint8 bounds on single ops and sequences."""
    for delta in (-128, 0, 127):
        harness = _install(
            monkeypatch, tmp_path / f"single-ok-{delta}",
            syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
        )
        out = console.scroll(unrestricted_cfg, "vm1", delta)
        assert out["ok"] is True
        assert harness.spawns == 1
        assert harness.calls() == [("ps2", "SetScrollPosition", "ScrollPositionDelta")]

    for delta in (128, -129):
        harness = _install(
            monkeypatch, tmp_path / f"single-bad-{delta}",
            syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
        )
        with pytest.raises(console.ConsoleError, match="PS/2 scroll delta"):
            console.scroll(unrestricted_cfg, "vm1", delta)
        assert harness.spawns == 1 and harness.calls() == []

    harness = _install(
        monkeypatch, tmp_path / "sequence-ok",
        syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", [
        {"action": "scroll", "delta": -128},
        {"action": "scroll", "delta": 0},
        {"action": "scroll", "delta": 127},
    ])
    assert out["ok"] is True and all(s.get("ok") for s in out["steps"])
    assert harness.spawns == 1
    assert harness.calls() == [("ps2", "SetScrollPosition", "ScrollPositionDelta")] * 3

    harness = _install(
        monkeypatch, tmp_path / "sequence-bad",
        syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", [{"action": "scroll", "delta": 128}])
    assert out["steps"][0].get("ok") is False
    assert "PS/2 scroll delta" in out["steps"][0].get("error", "")
    assert harness.spawns == 1 and harness.calls() == []


def test_C7_sequence_routes_nonpositional_steps_to_ps2(monkeypatch, tmp_path, unrestricted_cfg):
    """AC7: run_sequence uses PS/2 for button/scroll/click-here when disabled."""
    harness = _install(
        monkeypatch, tmp_path,
        syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0,
    )
    out = console.run_sequence(unrestricted_cfg, "vm1", [
        {"action": "mouse_button", "button": 1, "is_down": True},
        {"action": "scroll", "delta": 1},
        {"action": "click"},
    ])
    assert out["ok"] is True
    assert all(s.get("ok") for s in out["steps"]), f"AC7: sequence step failed: {out['steps']}"
    assert out.get("mouse_device") == "ps2", f"AC7: sequence disclosure missing: {out}"
    assert out.get("mouse_fallback_reason") == "synthetic_disabled"
    assert out.get("synthetic_return_value") is None
    assert harness.spawns == 1
    assert harness.calls() == [
        ("ps2", "SetButtonState", "ButtonIndex,ButtonState"),
        ("ps2", "SetScrollPosition", "ScrollPositionDelta"),
        ("ps2", "ClickButton", "ButtonIndex"),
    ]


def test_C8_sequence_positional_refuses_unsupported_synthetic(monkeypatch, tmp_path, unrestricted_cfg):
    """AC8: positional sequence steps fail early and never use PS/2 positioning."""
    positional = (
        ("move", [{"action": "mouse_move", "x": 10, "y": 10}]),
        ("click", [{"action": "click", "x": 10, "y": 10}]),
        ("mixed", [
            {"action": "mouse_button", "button": 1, "is_down": True},
            {"action": "mouse_move", "x": 10, "y": 10},
        ]),
    )
    for label, kwargs in (
        ("absent", dict(syn_present=0, ps2_present=1, syn_rc=0, ps2_rc=0)),
        ("disabled", dict(syn_present=1, syn_enabled=3, ps2_present=1, syn_rc=32768, ps2_rc=0)),
    ):
        for case, steps in positional:
            harness = _install(monkeypatch, tmp_path / f"{label}-{case}", **kwargs)
            with pytest.raises(console.ConsoleError, match="no synthetic mouse"):
                console.run_sequence(unrestricted_cfg, "vm1", steps)
            assert harness.spawns == 1
            assert harness.calls() == []
