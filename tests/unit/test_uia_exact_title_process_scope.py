"""Issue #171 acceptance checks (trace 171-46-uia-scope-and-visual-grounding).

WHAT THIS FILE PINS: `Get-WindowScopeSet`'s EXACT-title branch
(`src/hyperv_mcp/guest/uia_helper.ps1`, the `if ($selector['window_title'])`
block) must resolve a selector naming an exact window title AND a process
name to the windows OWNED BY that process, whatever the desktop's enumeration
order is.  At base the branch reads the process filter off `$found[0]` alone
and answers `@($found[0])`, so when another process owns a same-titled window
that enumerates FIRST, the selector answers NO ELEMENTS even though a
title-matching window owned by the requested process exists.

DRIVEN FOR REAL: the REAL shipped helper (the packaged `uia_helper.ps1`
resource, extracted verbatim) runs under REAL Windows PowerShell 5.1 on this
host against REAL top-level windows: a child powershell.exe owns a WinForms
form whose `.Text` is the exact title, an mshta.exe serves an `.hta` file
whose `<title>` is the SAME exact title.  No branch is mocked.  The harness
is COPIED from tests/unit/test_uia_refs_actions.py rather than imported: this
file is a FROZEN check, so it must not depend on another file's bytes, and it
must not drag that file's `hyperv_mcp.server` import (mcp 2.x) into a check
that only needs the packaged helper resource.

THE ORDERING PRECONDITION IS OBSERVED, NEVER ASSUMED: the false negative
needs the OTHER process's window to enumerate FIRST.  The probe reports each
match's owning process IN ORDER and forces the wanted window to the top of
the Z-order (SetWindowPos / HWND_TOPMOST) when the order is not the required
one.  The check FAILS LOUDLY when the precondition cannot be established --
it never silently passes, and a skip is reserved for the environmental
reasons only (no powershell.exe, no interactive desktop, UIA unavailable).
`ZCODE_171_FORCE_TARGET_FIRST=1` forces the WRONG order (the target first):
it can only make the check fail, never pass.

MUTATIONS THAT KILL EACH ASSERTION: the branch keeps the process filter on
`$found[0]` alone (the base defect) -> the requested process's window
resolves to NO elements -> the first test fails; the branch drops the
process filter and returns `$found[0]` unconditionally -> the requested
process's selector resolves to the OTHER process's window -> the
survivor-owner assertion fails; the branch filters every match but returns
only the FIRST survivor -> the two-same-process-windows scenario resolves to
one window instead of two -> the second test fails; the check stops
enforcing the ordering precondition -> the check would pass on the unfixed
tree (vacuous), so the precondition assertion is what makes it RED at base.
"""

from __future__ import annotations

import importlib.resources
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest

_PS_EXE = "powershell.exe"
_PROBE_JSON_MARKER = "===PROBE-JSON==="

#: the process that owns the WINDOW THE SELECTOR ASKS FOR (a child
#: powershell.exe running a WinForms form).
_TARGET_PROC = "powershell"
#: the process that owns the SAME-TITLED window of another process.
_OTHER_PROC = "mshta"
#: a process that owns no title-matching window at all.
_NO_PROC = "zz-no-such-process-zz"


# The real-helper harness (copied from tests/unit/test_uia_refs_actions.py;
# see the module docstring for why it is copied and not imported).

def _helper_text() -> str:
    """The PACKAGED helper script bytes (what the host installs)."""
    return (
        importlib.resources.files("hyperv_mcp")
        .joinpath("guest")
        .joinpath("uia_helper.ps1")
        .read_text(encoding="utf-8")
    )


def _extract_ps_function(text: str, name: str) -> str:
    """Extract `function <name> { ... }` (balanced braces) from script text."""
    idx = text.find("function " + name)
    assert idx != -1, f"{name} is missing from the shipped helper script"
    start = text.find("{", idx)
    assert start != -1, f"{name} has no body"
    depth = 0
    for pos in range(start, len(text)):
        depth += (text[pos] == "{") - (text[pos] == "}")
        if depth == 0:
            return text[idx:pos + 1]
    raise AssertionError(f"{name} has unbalanced braces in the shipped helper script")


#: every shipped helper function the driven verbs can reach, minus the
#: pipe/serve plumbing (the serve loop injects the same set into every
#: worker runspace via $functionNames).
_REAL_HELPER_PROBE_FUNCTIONS = (
    "Get-OwnIdentity", "Get-LiveUuid", "Test-OwnsInputDesktop",
    "Get-LockState", "Get-ForegroundWindow", "Get-ElementProcessName",
    "ConvertTo-Condition", "Resolve-Target", "Get-WindowScopeSet",
    "New-WalkCache", "Get-ElementResult", "Select-One", "Enter-Snapshot",
    "Resolve-Ref", "Invoke-Request",
)


def _helper_native_pinvoke_block(text: str) -> str:
    """The shipped P/Invoke Add-Type block, verbatim."""
    start = text.find("Add-Type -Namespace HypervMcp.Uia -Name Native")
    assert start != -1, (
        "the shipped helper's native P/Invoke block is missing")
    end = text.find("'@", start)
    assert end != -1, "the native P/Invoke block is unterminated"
    return text[start:end + 2]


def _build_real_helper_probe(body: str) -> str:
    """One probe script: the shipped function texts + the synchronized
    snapshot store + the session/install variables Invoke-Request reads,
    then `body`."""
    text = _helper_text()
    parts = [
        "$ErrorActionPreference = 'Stop'",
        "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false",
        "Add-Type -AssemblyName UIAutomationClient -ErrorAction Stop",
        "Add-Type -AssemblyName UIAutomationTypes -ErrorAction Stop",
        _helper_native_pinvoke_block(text),
    ]
    parts += [_extract_ps_function(text, name)
              for name in _REAL_HELPER_PROBE_FUNCTIONS]
    parts += [
        "function Probe-Request([string]$verb, $reqArgs, $selector, $ref) {",
        "    $req = @{ id = 'probe-id'; verb = $verb; args = $reqArgs;",
        "              agent_id = 'probe'; nonce = 'probe-nonce';",
        "              min_version = 'probe';",
        "              target = @{ vm_guid = 'probe-uuid';",
        "                          user_sid = $identity.sid;",
        "                          session_id = $identity.session_id } }",
        "    if ($null -ne $selector) { $req['selector'] = $selector }",
        "    if ($null -ne $ref) { $req['ref'] = $ref }",
        "    return $req",
        "}",
        "$SnapshotStore = [hashtable]::Synchronized(@{ counter = 0; windows = @{} })",
        "$HelperVersion = 'probe'; $ownNonce = 'probe-nonce'",
        "$recordedUuid = 'probe-uuid'; $global:LiveUuid = 'probe-uuid'",
        "$identity = Get-OwnIdentity",
        "$legacyPattern = $null",
        "try { $legacyPattern = [System.Windows.Automation.LegacyIAccessiblePattern]::Pattern } catch { $legacyPattern = $null }",
        "$MaxDepth = 32; $MaxElements = 500; $MaxMatches = 200",
        "$MaxValueChars = 65536",
    ]
    return "\n".join(parts) + "\n" + body


def _run_real_helper_probe(body: str, workdir: Path) -> dict:
    """Run one probe body against the real helper functions under Windows
    PowerShell 5.1 and parse its JSON answer.  Skips when powershell.exe is
    absent (non-Windows)."""
    if shutil.which(_PS_EXE) is None:
        pytest.skip("powershell.exe is absent (non-Windows host)")
    path = workdir / "uia-171-probe.ps1"
    path.write_text(_build_real_helper_probe(body), encoding="utf-8-sig")
    proc = subprocess.run(
        [_PS_EXE, "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
         "Bypass", "-File", str(path)],
        capture_output=True, timeout=110)
    out = proc.stdout.decode("utf-8", "replace")
    err = proc.stderr.decode("utf-8", "replace")
    assert proc.returncode == 0, (
        "the real-helper probe process failed -- stderr tail: "
        f"{err[-1500:]!r}")
    assert _PROBE_JSON_MARKER in out, (
        f"the real-helper probe printed no JSON marker; stdout: "
        f"{out[-1500:]!r}; stderr tail: {err[-500:]!r}")
    return json.loads(out.rsplit(_PROBE_JSON_MARKER, 1)[1].strip())


# The scenario: two top-level windows, ONE exact title, TWO different
# owning processes.

#: the child powershell.exe's script: THREE WinForms forms -- one carrying
#: the title of the DISCRIMINATING scenario and TWO carrying the title of
#: the EVERY-SURVIVOR scenario (same process, same title).
_FORM_SCRIPT = """$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
foreach ($t in @('__TITLE_A__','__TITLE_B__','__TITLE_B__')) {
  $f = New-Object System.Windows.Forms.Form
  $f.Text = $t
  $f.Show()
}
Start-Sleep -Seconds 60
"""

#: the OTHER process's window: an .hta served by mshta.exe whose <title> is
#: the SAME exact title as the target form's.
_HTA_FILE = """<html><head><title>__TITLE_A__</title></head>
<body><script language="javascript">
window.setInterval(function() {}, 1000);
window.setTimeout(function() { window.close(); }, 55000);
</script></body></html>
"""

#: the probe body: build the two windows, OBSERVE the enumeration order,
#: force it when needed, then ask the shipped helper.
_PROBE_BODY = r"""
$titleA = '__TITLE_A__'
$titleB = '__TITLE_B__'
$formScript = '__FORM_SCRIPT__'
$htaFile = '__HTA_FILE__'
$forceTargetFirst = __FORCE_TARGET_FIRST__

Add-Type -Namespace Zcode171 -Name Win -MemberDefinition @'
[DllImport("user32.dll", SetLastError=true)] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);
'@

$root = [System.Windows.Automation.AutomationElement]::RootElement
$desktop = @()
if ($null -ne $root) {
    $desktop = @($root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition))
}
if ($desktop.Count -eq 0) {
    '===PROBE-JSON==='
    @{ skip = 'no_interactive_desktop'; reason = 'the UIA desktop exposes no top-level window on this host (no interactive desktop, or UIA unavailable)' } | ConvertTo-Json -Compress
    exit 0
}
function Get-TitleMatches([string]$title) {
    $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::NameProperty, $title)
    $found = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)
    $out = @()
    for ($i = 0; $i -lt $found.Count; $i++) {
        $el = $found[$i]
        $owner = $null
        try { $owner = Get-ElementProcessName $el } catch { $owner = $null }
        $hwnd = 0
        try { $hwnd = [int64]$el.Current.NativeWindowHandle } catch { $hwnd = 0 }
        $out += ,@{ owner = $owner; hwnd = $hwnd }
    }
    if ($out.Count -eq 0) { return @() }
    return $out
}
function Probe-Selector([hashtable]$sel) {
    # the scope set the shipped branch returns, its owners, and what the
    # shipped find verb answers for the same selector
    $sc = Get-WindowScopeSet $sel
    $cnt = 0
    $owners = @()
    if ($null -ne $sc) {
        $cnt = @($sc).Count
        foreach ($e in @($sc)) {
            $n = $null
            try { $n = Get-ElementProcessName $e } catch { $n = $null }
            $owners += ,$n
        }
    }
    $frame = $null
    try { $frame = Invoke-Request (Probe-Request 'find' @{} $sel $null) }
    catch { return @{ count = $cnt; owners = @($owners); find = @{ count = -1; error_class = 'probe_exception' } } }
    $fc = 0
    $cls = $null
    if ($null -ne $frame) {
        if ($frame.ok -eq $true) {
            $els = $null
            try { $els = $frame.result['elements'] } catch { $els = $null }
            if ($null -ne $els) { $fc = @($els).Count }
        } else { $cls = [string]$frame.error_class }
    }
    return @{ count = $cnt; owners = @($owners); find = @{ count = $fc; error_class = $cls } }
}

$ps = $null
$hta = $null
try {
    $ps = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-WindowStyle','Hidden','-File', $formScript -PassThru
    Start-Sleep -Seconds 4
    $hta = Start-Process -FilePath 'mshta.exe' -ArgumentList $htaFile -PassThru
    Start-Sleep -Seconds 4
    # wait until BOTH same-titled windows exist, then let the OTHER window
    # finish its startup raise before the order is pinned
    $deadline = (Get-Date).AddSeconds(30)
    $ownersA = @()
    while ((Get-Date) -lt $deadline) {
        $ownersA = @(Get-TitleMatches $titleA | ForEach-Object { $_.owner })
        $nTarget = @($ownersA | Where-Object { $_ -eq 'powershell' }).Count
        $nOther = @($ownersA | Where-Object { $_ -eq 'mshta' }).Count
        if ($nTarget -ge 1 -and $nOther -ge 1) { break }
        Start-Sleep -Milliseconds 500
    }
    Start-Sleep -Seconds 3
    # OBSERVE the enumeration order; force it when it is not the one the
    # scenario needs (the Z-order is not guaranteed), then verify it.
    $wantFirst = 'mshta'
    if ($forceTargetFirst) { $wantFirst = 'powershell' }
    $attempts = 0
    $ownersEnforced = @()
    for ($try = 0; $try -lt 8; $try++) {
        $attempts = $try + 1
        $matchesA = @(Get-TitleMatches $titleA)
        $forced = $null
        foreach ($m in $matchesA) { if ($m.owner -eq $wantFirst) { $forced = $m; break } }
        if ($null -ne $forced) {
            [Zcode171.Win]::SetWindowPos([IntPtr]$forced.hwnd, [IntPtr](-1), 0, 0, 0, 0, 0x0043) | Out-Null
        }
        Start-Sleep -Milliseconds 700
        $ownersEnforced = @(Get-TitleMatches $titleA | ForEach-Object { $_.owner })
        if ($ownersEnforced.Count -gt 0 -and $ownersEnforced[0] -eq $wantFirst) { break }
    }
    $firstEnforced = $null
    if ($ownersEnforced.Count -gt 0) { $firstEnforced = $ownersEnforced[0] }
    # the order AT QUERY TIME, before the shipped helper is asked
    $ownersA = @(Get-TitleMatches $titleA | ForEach-Object { $_.owner })
    $firstOwner = $null
    if ($ownersA.Count -gt 0) { $firstOwner = $ownersA[0] }
    $selTarget = @{ window_title = $titleA; process_name = 'powershell' }
    $selOther = @{ window_title = $titleA; process_name = 'mshta' }
    $selNone = @{ window_title = $titleA; process_name = '__NO_PROC__' }
    $selB = @{ window_title = $titleB; process_name = 'powershell' }
    $target = (Probe-Selector $selTarget); $other = (Probe-Selector $selOther)
    $none = (Probe-Selector $selNone); $both = (Probe-Selector $selB)
    $noProcess = (Probe-Selector @{ window_title = $titleA })  # diagnostics only: the issue scopes the no-process_name path OUT
    # ... and the order still holding AFTER the queries
    $ownersFinal = @(Get-TitleMatches $titleA | ForEach-Object { $_.owner })
    $firstFinal = $null
    if ($ownersFinal.Count -gt 0) { $firstFinal = $ownersFinal[0] }
    '===PROBE-JSON==='
    @{
      title_a = $titleA; title_b = $titleB
      owners_a = @($ownersA); first_owner_a = $firstOwner
      owners_final = @($ownersFinal); first_owner_final = $firstFinal
      first_owner_enforced = $firstEnforced; order_attempts = $attempts
      want_first = $wantFirst; force_target_first = $forceTargetFirst
      owners_b = @(Get-TitleMatches $titleB | ForEach-Object { $_.owner })
      target = $target; other = $other; none = $none; both = $both
      no_process = $noProcess
    } | ConvertTo-Json -Depth 8 -Compress
} finally {
    if ($null -ne $hta) { try { Stop-Process -Id $hta.Id -Force -ErrorAction Stop } catch { } }
    if ($null -ne $ps) { try { Stop-Process -Id $ps.Id -Force -ErrorAction Stop } catch { } }
}
"""


def _count(value) -> int:
    """A probe count as an int (-1 when the probe did not report one)."""
    if isinstance(value, bool) or not isinstance(value, int):
        return -1
    return value


@pytest.fixture(scope="module")
def probe_answer(tmp_path_factory):
    """Build the two same-titled windows on this desktop and ask the REAL
    shipped helper about them.  One probe run serves both checks."""
    workdir = tmp_path_factory.mktemp("uia171")
    tag = f"zcode-171-dupe-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    title_a = f"{tag}-A"
    title_b = f"{tag}-B"
    form_script = workdir / "forms.ps1"
    form_script.write_text(
        _FORM_SCRIPT.replace("__TITLE_A__", title_a).replace("__TITLE_B__", title_b),
        encoding="utf-8-sig")
    hta_file = workdir / "other.hta"
    hta_file.write_text(_HTA_FILE.replace("__TITLE_A__", title_a), encoding="ascii")
    force = "$true" if os.environ.get("ZCODE_171_FORCE_TARGET_FIRST") == "1" else "$false"
    body = (_PROBE_BODY
            .replace("__TITLE_A__", title_a)
            .replace("__TITLE_B__", title_b)
            .replace("__FORM_SCRIPT__", str(form_script))
            .replace("__HTA_FILE__", str(hta_file))
            .replace("__FORCE_TARGET_FIRST__", force)
            .replace("__NO_PROC__", _NO_PROC))
    return _run_real_helper_probe(body, workdir)


def _skip_or_fail(out: dict) -> None:
    """Skip ONLY for the environmental reasons; everything else must be
    judged by an assertion (a skip is never a pass)."""
    if out.get("skip"):
        pytest.skip(f"{out.get('skip')}: {out.get('reason')}")


def test_exact_title_scope_resolves_the_requested_process_when_the_other_enumerates_first(
        probe_answer):
    """DISCRIMINATING (issue #171): with the OTHER process's same-titled
    window enumerating FIRST, the exact-title branch must still resolve the
    REQUESTED process's window.

    RED at base: the branch reads the process filter off `$found[0]` alone,
    so the requested process's window is never inspected and the selector
    answers no elements.  GREEN after the fix: the branch filters EVERY
    title match by owning process and returns every survivor.  The
    PRESERVING legs ride along: a process that owns no title-matching window
    still resolves to ZERO elements, and the other process's own selector
    still resolves (the branch must not break the case where the first match
    IS the requested process)."""
    out = probe_answer
    _skip_or_fail(out)
    owners = out.get("owners_a") or []
    assert len(owners) >= 2, (
        "the scenario must construct TWO top-level windows carrying the same "
        f"exact title (one per process); observed owners {owners!r} for title "
        f"{out.get('title_a')!r} (probe answer: {out!r})")
    assert out.get("first_owner_a") == _OTHER_PROC, (
        "the ORDERING PRECONDITION is not established: the OTHER process's "
        f"same-titled window must enumerate FIRST; observed owners {owners!r}, "
        f"first owner {out.get('first_owner_a')!r}, enforced first owner "
        f"{out.get('first_owner_enforced')!r}, order attempts "
        f"{out.get('order_attempts')!r} -- without that order the false "
        "negative this check pins cannot occur and the check would pass "
        "vacuously")
    assert out.get("first_owner_final") == _OTHER_PROC, (
        "the ORDERING PRECONDITION did not hold while the shipped helper was "
        "asked: the OTHER process's window must still enumerate FIRST after "
        f"the queries; observed owners {out.get('owners_final')!r} (probe "
        f"answer: {out!r})")
    target = out.get("target") or {}
    assert _count(target.get("count")) >= 1, (
        "the exact-title branch must resolve the REQUESTED process's "
        "same-titled window even when the other process's window enumerates "
        f"first; the scope set carried {_count(target.get('count'))} "
        f"element(s) (probe answer: {out!r})")
    assert target.get("owners") == [_TARGET_PROC], (
        "every survivor of the exact-title branch must be owned by the "
        f"REQUESTED process {_TARGET_PROC!r}; observed owners "
        f"{target.get('owners')!r} (probe answer: {out!r})")
    assert _count((target.get("find") or {}).get("count")) >= 1, (
        "the find verb must answer at least one element for the requested "
        f"process's same-titled window; got {target.get('find')!r} (probe "
        f"answer: {out!r})")
    # PRESERVING: a process that owns no title-matching window resolves to
    # ZERO elements (the process filter must still apply).
    none = out.get("none") or {}
    assert _count(none.get("count")) == 0, (
        "a process_name that owns no title-matching window must resolve to "
        f"ZERO elements; the scope set carried {_count(none.get('count'))} "
        f"(probe answer: {out!r})")
    assert _count((none.get("find") or {}).get("count")) == 0, (
        "the find verb must answer NO elements for a process_name that owns "
        f"no title-matching window; got {none.get('find')!r} (probe answer: "
        f"{out!r})")
    # PRESERVING: the other process's own selector still resolves (the
    # branch must not break the case where the first match IS the requested
    # process).
    other = out.get("other") or {}
    assert _count(other.get("count")) >= 1, (
        f"the {_OTHER_PROC!r} process's own selector must still resolve its "
        f"own same-titled window; the scope set carried "
        f"{_count(other.get('count'))} element(s) (probe answer: {out!r})")
    assert _count((other.get("find") or {}).get("count")) >= 1, (
        f"the find verb must still answer elements for the {_OTHER_PROC!r} "
        f"process's own same-titled window; got {other.get('find')!r} (probe "
        f"answer: {out!r})")


def test_exact_title_scope_returns_every_survivor_owned_by_the_requested_process(
        probe_answer):
    """DISCRIMINATING (issue #171, the owner's stated semantics): the
    exact-title branch must return EVERY title match owned by the requested
    process -- not merely the first process-matching one.

    The scenario carries TWO same-titled windows owned by the SAME process,
    so "every survivor" is observable: the scope set must carry both.  RED
    at base: the branch answers `@($found[0])` -- one window; a fix that
    filters every match but returns only the FIRST survivor stays RED here.
    GREEN after the fix: both windows survive."""
    out = probe_answer
    _skip_or_fail(out)
    owners_b = out.get("owners_b") or []
    target_owners_b = [o for o in owners_b if o == _TARGET_PROC]
    assert len(target_owners_b) >= 2, (
        "the scenario must construct TWO same-titled windows owned by the "
        f"SAME process; observed owners {owners_b!r} for title "
        f"{out.get('title_b')!r} (probe answer: {out!r})")
    both = out.get("both") or {}
    assert _count(both.get("count")) == len(target_owners_b), (
        "the exact-title branch must return EVERY title match owned by the "
        f"requested process ({len(target_owners_b)} such window(s) exist), "
        f"not just the first survivor; the scope set carried "
        f"{_count(both.get('count'))} (probe answer: {out!r})")
    assert set(both.get("owners") or []) == {_TARGET_PROC}, (
        "every survivor of the exact-title branch must be owned by the "
        f"REQUESTED process {_TARGET_PROC!r}; observed owners "
        f"{both.get('owners')!r} (probe answer: {out!r})")
