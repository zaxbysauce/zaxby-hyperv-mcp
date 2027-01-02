"""Guest command/script execution via PowerShell Direct (VMBus, no network).

Transport: the inner script is base64-encoded, and the guest temp .ps1 is
created INSIDE the guest scriptblock (PowerShell remoting does not carry
caller scope — host-side variables would arrive as $null), then executed by a
child powershell inside the guest:
  - non-elevated: Start-Process -RedirectStandardOutput/-RedirectStandardError
    gives TRUE stdout/stderr separation and a real exit code.
  - elevated: Start-Process -Verb RunAs cannot combine with the redirect
    parameters, so the child redirects its own merged stream (`*>`); stdout
    carries both streams and stderr is reported empty — documented behavior.
Start-Process parameters are splatted so the invocation is ONE statement (a
bare continuation line after `-ArgumentList @(...)` parses as a separate
command on PS 5.1 — regression-tested). The scriptblock emits its result
object raw and the host converts once (double-encoding would make the host
see a JSON string instead of a dict).

Host timeout kills the host-side process tree (Job Object); the guest-side
child may keep running — the result says so explicitly. Guest temp files are
removed in finally blocks; a host timeout can leak them in the guest %TEMP%
(documented residual, surfaced by integration cleanup reports).
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import time

from . import credentials, policy, psdsessions, pswindows, timing, vmident, vmlocks
from .config import Config
from .credentials import CredentialSet

GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def validate_vm_guid(guid: str) -> str:
    """Raise ValueError unless guid is a well-formed VM GUID.

    Gate for every PYTHON-side binding of a caller-supplied id:
    vmident.resolve, vm_target_preamble and psdirect_vm_target_id all call
    this before the GUID reaches a generated script. (Console's %GUID%
    templating substitutes the already-validated ref.id returned by
    vmident.resolve; the resolver's own PS-side anchored match remains the
    authoritative shape filter.)
    """
    # fullmatch: a `$`-anchored match would accept a trailing newline, which
    # survives into VMRef.id and splits the vm_lock key space (review PRR-012).
    if not isinstance(guid, str) or not GUID_RE.fullmatch(guid):
        raise ValueError(f"vm_id is not a valid VM GUID: {guid!r}")
    return guid

_GRACE_S = 10

# Emitted immediately BEFORE the user's command/script invoke in every sync
# builder (PRR-003 / CUB-7): $LASTEXITCODE survives later cmdlets, so a stale
# code set before the invoke could mask the invoke's own failure in the
# LE-first tail below. With the reset, any code the tail sees was set by the
# invoked command itself. The tail keeps LE-first precedence: a native exit
# N still propagates N; a failing cmdlet with no code exits 1.
_LE_RESET = "$global:LASTEXITCODE = $null"

_EXIT_PROPAGATION = (
    "$ok = $?"
    "\nif ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE } "
    "elseif ($ok) { exit 0 } else { exit 1 }"
)


def psdirect_prefix(cred: CredentialSet, cfg=None) -> str:
    """PSCredential construction lines; the password arrives via stdin b64.

    Local mode (cfg None or no hyperv.host): byte-identical to the historic
    emission — the exact lines are pinned by tests/unit/test_guestexec.py.

    Remote mode (issue #43): the whole envelope executes inside the remote
    scriptblock, which cannot read local stdin; the password line was read
    by the composer's local preamble and crossed the hop as the scriptblock
    parameter $__p0, so the first line consumes that parameter instead.
    """
    first = (
        "$secRaw = $__p0"
        if pswindows.hyperv_host(cfg)
        else "$secRaw = [Console]::In.ReadLine()"
    )
    return "\n".join([
        first,
        "$secText = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($secRaw))",
        "$sec = $secText | ConvertTo-SecureString -AsPlainText -Force",
        f"$cred = [System.Management.Automation.PSCredential]::new({pswindows.ps_quote(cred.username)}, $sec)",
        "$secRaw = $null; $secText = $null; $sec = $null",
    ])


def psdirect_vm_target(vm_name: str) -> str:
    """PowerShell lines resolving the VM GUID into $vmTarget (caller emits it).

    Invoke-Command -VMName and Get-VM -Name intermittently fail with 'does not
    resolve to a single virtual machine' or 'Call cancelled' when the vmms WMI
    provider is under stress, even with a unique name. Resolving the GUID once
    via the virtualization CIM namespace and binding by -VMId/-Id everywhere is
    deterministic; the bounded retry rides out transient WMI cancellations.
    The filter is a literal -eq (ps_quote, no wildcard escaping — wildcard
    chars are inert by construction) restricted to GUID-shaped Msvm_ComputerSystem
    instances (full 8-4-4-4-12 shape, anchored), because the namespace also contains the HOST computer system
    (observed live: ElementName='VSAN', Name='VSAN' — not a GUID), which would
    otherwise hijack resolution when the VM name equals the host name. A
    duplicate VM name is ambiguous exactly like the old -VMName binding, so it
    throws instead of silently picking one. NOTE: the emitted script only
    ASSIGNS $vmTarget — append a bare '$vmTarget' line (or consume it in a
    larger script) when the value itself must be captured.
    """
    return "\n".join([
        "$vmTarget = $null",
        "$vmResolveError = ''",
        "$vmFinal = $false",
        "foreach ($vmAttempt in 1..3) {",
        "    try {",
        "        $vmCandidates = @(",
        "            Get-CimInstance -Namespace root/virtualization/v2 -ClassName Msvm_ComputerSystem"
        " -ErrorAction Stop |",
        f"            Where-Object {{ ($_.ElementName -eq {pswindows.ps_quote(vm_name)})"
        " -and ($_.Name -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') }",
        "        )",
        "        $vmResolveError = ''",
        "        if ($vmCandidates.Count -gt 1) {",
        "            $vmResolveError = 'target VM name is not unique; candidates: ' + (($vmCandidates | ForEach-Object { $_.ElementName + '=' + $_.Name }) -join ', ')",
        "            $vmFinal = $true",
        "            break",
        "        }",
        "        if ($vmCandidates.Count -eq 1) {",
        "            $vmTarget = $vmCandidates[0].Name",
        "            break",
        "        }",
        "        # A clean enumeration with no match is authoritative: do not retry.",
        "        $vmResolveError = 'target VM not found by name'",
        "        $vmFinal = $true",
        "        break",
        "    } catch {",
        "        $vmResolveError = $_.Exception.Message",
        "    }",
        "    if ($vmAttempt -lt 3) { Start-Sleep -Seconds 2 }",
        "}",
        "if (-not $vmTarget) {",
        "    if (-not $vmResolveError) { $vmResolveError = 'target VM not found by name' }",
        "    if ($vmFinal) { throw ('target VM resolution failed: {0}' -f $vmResolveError) }",
        "    throw ('target VM resolution failed after retries: {0}' -f $vmResolveError)",
        "}",
    ])


def psdirect_vm_target_id(guid: str) -> str:
    """PowerShell lines addressing a VM by its validated GUID and emitting the
    VM's NAME as the bare final stdout line (the by-id counterpart of the
    by-name resolver's bare `$vmTarget` emit; vmident.resolve consumes the
    name for the policy check). The GUID is regex-validated here and in
    vm_target_preamble, so only a well-formed literal can reach the script.
    """
    validate_vm_guid(guid)
    return "\n".join([
        f"$vmTarget = {pswindows.ps_quote(guid)}",
        "$vm = Get-VM -Id $vmTarget -ErrorAction Stop",
        "$vm.Name",
    ])


def vm_target_preamble(guid: str) -> str:
    """The action-script opener: bind $vmTarget to a validated GUID.

    Replaces the inline name-resolver embed in scripts whose caller has
    already resolved the identity host-side (vmident.resolve), so the lock
    key and the acted-on VM can never differ. Scripts that need a VM object
    keep their own `$vm = Get-VM -Id $vmTarget` fetch line after this.
    """
    validate_vm_guid(guid)
    return f"$vmTarget = {pswindows.ps_quote(guid)}"


def _truncate(value: str, limit_bytes: int) -> tuple[str, bool]:
    raw = value.encode("utf-8", "replace")
    if len(raw) <= limit_bytes:
        return value, False
    return raw[:limit_bytes].decode("utf-8", "ignore"), True


def _result_ok(cfg: Config, exit_code, stdout: str, stderr: str, vm_name: str = "") -> dict:
    stdout, t_out = _truncate(stdout, cfg.max_output_bytes)
    stderr, t_err = _truncate(stderr, cfg.max_output_bytes)
    return {
        "ok": True,
        "exit_code": int(exit_code) if exit_code is not None else None,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": False,
        "truncated": t_out or t_err,
        # Resolved display name (never the raw caller input) so the server's
        # audit adoption can attribute by-id calls (PRR-005).
        "vm_name": vm_name,
    }


def _result_err(cfg: Config, error: str, error_class: str) -> dict:
    error, _ = _truncate(pswindows.redact(error), cfg.max_output_bytes)
    return {"ok": False, "error": error, "error_class": error_class}


def _elevated_body() -> str:
    # -Verb RunAs rejects -RedirectStandardOutput; the child merges its own
    # streams via *> into one file, so stderr stays empty on this path.
    # Splatting keeps Start-Process a single statement.
    return """
$outf = [System.IO.Path]::GetTempFileName()
try {
    $q  = [string][char]39
    $dq = "$q$q"
    $cmdStr = '& ' + $q + $tmp.Replace($q, $dq) + $q + ' *> ' + $q + $outf.Replace($q, $dq) + $q
    $sp = @{
        FilePath     = 'powershell.exe'
        ArgumentList = @('-NonInteractive', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmdStr)
        Verb         = 'RunAs'
        Wait         = $true
        PassThru     = $true
    }
    $p = Start-Process @sp
    $ec = if ($null -ne $p) { $null = $p.Handle; $p.ExitCode } else { $null }
    $so = if (Test-Path -LiteralPath $outf) { [System.IO.File]::ReadAllText($outf) } else { '' }
    $se = ''
} finally {
    Remove-Item -LiteralPath $tmp, $outf -Force -ErrorAction SilentlyContinue
}
"""


def _normal_body() -> str:
    return """
$outf = [System.IO.Path]::GetTempFileName()
$errf = [System.IO.Path]::GetTempFileName()
try {
    $sp = @{
        FilePath               = 'powershell.exe'
        ArgumentList           = @('-NonInteractive', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $tmp)
        Wait                   = $true
        PassThru               = $true
        WindowStyle            = 'Hidden'
        RedirectStandardOutput = $outf
        RedirectStandardError  = $errf
    }
    $p = Start-Process @sp
    $ec = if ($null -ne $p) { $null = $p.Handle; $p.ExitCode } else { $null }
    $so = if (Test-Path -LiteralPath $outf) { [System.IO.File]::ReadAllText($outf) } else { '' }
    $se = if (Test-Path -LiteralPath $errf) { [System.IO.File]::ReadAllText($errf) } else { '' }
} finally {
    Remove-Item -LiteralPath $tmp, $outf, $errf -Force -ErrorAction SilentlyContinue
}
"""


def _host_script(vm_id: str, inner_script: str, cred: CredentialSet, elevated: bool, cfg=None) -> str:
    body = _elevated_body() if elevated else _normal_body()
    # $enc MUST be passed via -ArgumentList (the comment at the Invoke-Command
    # says so — regression F-A round 2 caught it missing) and the temp .ps1 is
    # created INSIDE the guest scriptblock: caller scope does not cross the
    # remoting boundary. GetRandomFileName avoids GetTempFileName's base .tmp
    # residue (a fresh unique name, no side-effect file to clean up). The VM
    # is addressed by the pre-resolved GUID ($vmTarget preamble, vmident).
    #
    # The trailing __MCP_TIMING= line is the per-call cost breakdown (issue
    # #20). pswindows.run_ps splits it off stdout BEFORE any tool parses that
    # stdout — including before _run_inner's json.loads, which would otherwise
    # see "Extra data" — and feeds the values to the active call's collector.
    # Emitter and stripper ship together for that reason.
    #
    #   ps_startup_ms         host process start -> this script's first
    #                         statement. Honestly ordered (feedback PRR-017):
    #                         that first statement runs AFTER the transport's
    #                         _PS_PIN preamble ($ProgressPreference and
    #                         [Console]::OutputEncoding — and, on a remote
    #                         Hyper-V host, the WS-Man hop's own pins), so the
    #                         number INCLUDES those pin statements and the
    #                         EncodedCommand decode, not just bare startup.
    #   psdirect_session_ms   the Invoke-Command: PS Direct session setup plus
    #                         the guest round trip (what session reuse removes)
    #   guest_ms              the guest-side work, measured inside the scriptblock
    #
    # Every literal brace below is doubled because this is an f-string; see the
    # `}} -ArgumentList $enc` and `[PSCustomObject]@{{ ... }}` lines that were
    # already doubled. ps_startup_ms and psdirect_session_ms are cast to [int]
    # so ConvertTo-Json emits JSON integers the int-only marker parser accepts.
    # guest_ms is NOT cast from $null: a result object with no duration_ms
    # emits JSON null (PRR-017), which the parser drops — the field reads as
    # absent in the audit record, never as a fabricated "zero milliseconds".
    return f"""
$__mcpBorn = [Diagnostics.Process]::GetCurrentProcess().StartTime
$__mcpBornMs = [int]((Get-Date) - $__mcpBorn).TotalMilliseconds
{psdirect_prefix(cred, cfg)}
{vm_target_preamble(vm_id)}
$enc = '{pswindows.utf8_b64(inner_script)}'
$__mcpSw = [Diagnostics.Stopwatch]::StartNew()
$r = Invoke-Command -VMId $vmTarget -Credential $cred -ErrorAction Stop -ScriptBlock {{
    param($enc)
    $__mcpGuest = [Diagnostics.Stopwatch]::StartNew()
    $text = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($enc))
    $tmp  = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName() + '.ps1')
    [System.IO.File]::WriteAllText($tmp, $text, [System.Text.UTF8Encoding]::new($false))
{body}
    [PSCustomObject]@{{ exit_code=$ec; stdout=$so; stderr=$se; duration_ms=$__mcpGuest.ElapsedMilliseconds }}
}} -ArgumentList $enc
$__mcpSessionMs = $__mcpSw.ElapsedMilliseconds
$r | ConvertTo-Json -Compress -Depth 2
$__mcpGuestMs = if ($null -ne $r.duration_ms) {{ [int]$r.duration_ms }} else {{ $null }}
"__MCP_TIMING=" + (@{{ ps_startup_ms=[int]$__mcpBornMs; psdirect_session_ms=[int]$__mcpSessionMs; guest_ms=$__mcpGuestMs }} | ConvertTo-Json -Compress)
"""


def _pooled_pool(cfg: Config):
    """The pool this call may use, or None.

    Four conditions, all required: the config switch is on, a pool is installed,
    the mode is LOCAL (a pooled worker would have to be spawned on the remote
    host through a second transport this change does not add — issue #43), and a
    credential is available. Anything else takes the per-call path unchanged,
    which is what every unit test and every flag-off deployment exercises.

    The flag is read with the SCHEMA's default, not `False`: an attribute-missing
    config object means "not configured", and `Config.psdirect_session_reuse`
    defaults to True, so a defensive `False` here would silently invert the
    documented default while `policy_summary` still printed `True`.
    """
    if not getattr(cfg, "psdirect_session_reuse", True):
        return None
    if pswindows.hyperv_host(cfg):
        return None
    pool = psdsessions.DEFAULT
    return pool if pool is not None and not pool.stats().get("closed") else None


def _session_key(
    vm_id: str, cred: CredentialSet, role: str = "guest",
) -> psdsessions.SessionKey:
    """The pool key for one guest call: (VM GUID, credential profile, agent id,
    boot epoch). The agent id is the authenticated bearer-token client_id and is
    None on the paths that carry no identity — README.md:906-909 documents that
    in those modes all callers form one local principal, so None is one bucket
    rather than a blocker.

    ``role`` separates the admin and victim identities (issue #30): both
    resolve through the SAME named profile on one VM, so the role must widen
    the credential-profile component or a victim call could inherit an admin
    session (pinned by C19/C27 as ``<profile>#victim``)."""
    from . import auditlog

    component = psdsessions.credential_profile(cred)
    if role == "victim":
        component = f"{component}#victim"
    return psdsessions.SessionKey(
        vm_guid=vm_id,
        cred_profile=component,
        agent_id=auditlog.current_agent_id(),
        boot_epoch=None,
    )


def _run_pooled_raw(
    cfg: Config,
    pool,
    vm_id: str,
    inner_script: str,
    cred: CredentialSet,
    timeout_ms: int,
    elevated: bool = False,
    session_role: str = "guest",
):
    """Run one inner script over a REUSED PowerShell Direct session.

    Returns the worker's result, or None to fall back to the per-call path.

    The fallback is the load-bearing property: the pooled path is an
    optimisation, so it must never be able to fail a call the per-call path
    would have served. It falls back whenever it cannot produce a DEFINITIVE
    guest result — the pool is busy, the worker could not be spawned, the worker
    died, or two consecutive attempts failed at the session phase. A guest-phase
    result is definitive and is reported as-is.

    On a session-phase failure the worker is discarded and the call is retried
    exactly once on a fresh session; a guest-phase failure is a RESULT, not a
    transport fault, and is never retried — the guest already ran the script.
    An "unknown" outcome (the worker died, or answered unreadably) is reported
    as a transport failure without a retry and without a per-call fallback,
    because neither can prove the guest script never ran.
    """
    if pool is None:
        return None
    key = _session_key(vm_id, cred, role=session_role)
    # Bounded by the VM-lock budget, not the host-PowerShell one: this wait runs
    # INSIDE `vm_lock(mode="read")`, and a 60 s park here would hold the read
    # lock far past the `vm_lock_wait_s` a queued lifecycle writer is prepared
    # to wait (FND-02).
    wait_s = min(
        float(getattr(cfg, "host_powershell_wait_s", 0.0) or 0.0),
        float(getattr(cfg, "vm_lock_wait_s", 0.0) or 0.0),
    )
    try:
        worker = pool.acquire(key, wait_s, cred=cred)
    except psdsessions.SessionEpochDirty:
        # Issue #157: the dirty-epoch refusal is DISCLOSED at the tool
        # boundary — never silently converted into a per-call fallback (plan
        # round-2 blocker 10 / round-4 advisory 2). Both acquire sites and
        # the outer wrapper re-raise it.
        raise
    except Exception:
        return None

    def _attempt(session):
        result = session.run(inner_script, elevated=elevated, timeout_ms=timeout_ms)
        if result.timed_out:
            # A per-call timeout kills the worker (the guest work may still be
            # running); it must never be handed out again. The result itself is
            # definitive and is reported.
            pool.discard(session)
        return result

    try:
        opened_ms = pool.take_open_cost(worker)
        result = _attempt(worker)
        _report_pooled_timing(result, opened_ms)
        if not result.timed_out and _phase(result) == "session":
            pool.discard(worker)
            try:
                worker = pool.acquire(key, wait_s, cred=cred)
            except psdsessions.SessionEpochDirty:
                raise
            except Exception:
                return None
            try:
                result = _attempt(worker)
                _report_pooled_timing(result, pool.take_open_cost(worker))
            except Exception:
                pool.discard(worker)
                return None
            if not result.timed_out and _phase(result) == "session":
                # Two session-phase failures and still no guest-side effect:
                # hand the call to the per-call path rather than report a
                # transport error the caller could have avoided.
                pool.discard(worker)
                return None
        return result
    except psdsessions.SessionEpochDirty:
        raise
    except Exception:
        pool.discard(worker)
        return None
    finally:
        pool.release(worker)


def _report_pooled_timing(result, opened_ms: int | None) -> None:
    """Feed the audit timing collector for one pooled call.

    Honest by construction: a call that OPENED the worker reports the spawn and
    session-establishment cost it actually paid (`ps_spawns` incremented, the
    full trio); a call that REUSED a session reports the host-side time the
    worker really spent and increments no spawn, because no process was started.
    Without this the pooled path would be invisible in the audit record and the
    before/after comparison `soak_bench --session-reuse` exists to make would
    have nothing to compare.
    """
    collector = timing.current()
    if collector is None:
        return
    payload = _pooled_payload(result) or {}
    guest_ms = payload.get("duration_ms")
    if not isinstance(guest_ms, int):
        guest_ms = getattr(result, "guest_ms", None)
    if opened_ms is None:
        # A reused session: charge the worker's real host-side round trip, which
        # is the work this call actually caused, and claim no spawn.
        collector.add_pooled(
            int(getattr(result, "duration_ms", 0) or 0),
            {"guest_ms": guest_ms},
            spawned=False,
        )
        return
    collector.add_pooled(
        opened_ms,
        {
            "ps_startup_ms": opened_ms,
            # The session-establishment cost, measured HOST-SIDE across the
            # spawn and the handshake read. `PooledResult` carries no
            # `session_ms`, so this is the pool's own measurement rather than
            # the worker's; the request's round trip is charged to `ps_ms`
            # instead, so the marker does not silently mean two things.
            "psdirect_session_ms": opened_ms,
            "guest_ms": guest_ms,
        },
        spawned=True,
    )


def pooled_guest_payload(result):
    """The guest-side payload from a pooled worker's response.

    A pooled worker reports the per-call wrapper — `{exit_code, stdout, stderr,
    duration_ms}` — because it runs the SAME capture body the per-call host
    script runs. Callers whose inner script's stdout IS the payload (diagnostics,
    filetransfer) therefore have to take one more step than the per-call path
    and read `stdout`. Returning it here keeps that unwrap in one place.
    """
    payload = _pooled_payload(result)
    if payload is None:
        return {}
    raw = payload.get("stdout")
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        return json.loads(raw.strip())
    except json.JSONDecodeError:
        return {}


def _pooled_payload(result) -> dict | None:
    """The JSON object a pooled worker's response carries, or None if there
    isn't one. Every caller already json.loads this on the per-call path, so the
    pooled path reuses that exact unwrap rather than inventing a second shape."""
    raw = (getattr(result, "stdout", "") or "").strip()
    if not raw:
        # NO wrapper at all. Parsing this as "{}" would make an empty answer
        # read as a completed guest run with no fields, which is exactly the
        # misreading `_phase`'s "unknown" class exists to prevent.
        return None
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, AttributeError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _phase(result) -> str:
    """Classify a pooled worker's response as "session", "guest" or "unknown".

    - "session" — the worker's OWN failure frame says the session failed. Those
      frames are emitted by guards that run BEFORE the guest scriptblock is
      entered, so they prove no guest-side effect happened. Only this class is
      retryable on a fresh session.
    - "guest" — the guest scriptblock ran and produced a result. Definitive;
      never retried, because the guest already did the work.
    - "unknown" — the worker died or answered with something unreadable. This
      says nothing about whether the guest ran, so it is neither retried nor
      silently re-run through the per-call fallback: both would repeat a script
      that may already have had its effect.

    The distinction is load-bearing. Treating "unknown" as "session" — which is
    what a missing return code or an undecodable frame alone would suggest —
    makes the retry re-run a script that already ran in the guest.
    """
    payload = _pooled_payload(result)
    if payload is not None:
        # A wrapper exists, so the guest scriptblock ran far enough to report on
        # itself. Its own `phase` is the worker's statement about whether it
        # ever entered the inner script, and it is the ONLY retryable signal.
        return "session" if payload.get("phase") == "session" else "guest"
    # No wrapper: the worker died, timed out, or answered with something
    # unreadable. That says nothing about whether the guest ran.
    return "unknown"


def _run_pooled(
    cfg: Config,
    pool,
    vm_id: str,
    inner_script: str,
    cred: CredentialSet,
    timeout_ms: int,
    elevated: bool,
    session_role: str = "guest",
) -> dict | None:
    """The `_run_inner` envelope over a pooled call, or None to fall back."""
    result = _run_pooled_raw(
        cfg, pool, vm_id, inner_script, cred, timeout_ms, elevated, session_role,
    )
    if result is None:
        return None
    return _pooled_envelope(cfg, result, elevated, timeout_ms)


def _pooled_envelope(cfg: Config, result, elevated: bool, timeout_ms: int = 0) -> dict:
    """Turn a pooled worker's response into the same envelope _run_inner returns.

    The worker's own wrapper is read FIRST: it is the only thing that carries the
    worker's real error and its phase, and a failure frame deliberately has no
    `exit_code` — so testing the host-leg shape first would discard both and
    report a generic transport or parse error instead.
    """
    if result.timed_out:
        timeout_s = max(30, timeout_ms // 1000 + _GRACE_S) if timeout_ms else 30
        return {
            **_result_err(
                cfg,
                f"host timeout after {timeout_s}s; guest execution may still be running",
                "timeout",
            ),
            "timed_out": True,
        }
    raw = (result.stdout or "").strip()
    data = None
    if raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            return _result_err(
                cfg, f"guest result JSON parse failed: {exc} | raw: {raw[:200]!r}", "parse"
            )
        if isinstance(parsed, dict):
            data = parsed
    if data is not None and data.get("ok") is False:
        return _result_err(
            cfg,
            str(data.get("error") or "pooled session failure"),
            "transport" if data.get("phase") == "session" else "guest",
        )
    if data is None or "exit_code" not in data:
        # No readable wrapper: this is a host-leg failure, not a guest result.
        if result.returncode is None:
            return _result_err(cfg, result.stderr or "pooled session failure", "transport")
        return _result_err(cfg, f"unexpected guest result shape: {raw[:200]!r}", "parse")
    exit_code = data.get("exit_code")
    if exit_code is None:
        return _result_err(cfg, "guest child process produced no exit code", "guest")
    out = _result_ok(
        cfg, exit_code, data.get("stdout") or "", data.get("stderr") or "", vm_name=""
    )
    if elevated:
        out["note"] = (
            "elevated run: guest stdout/stderr are merged (RunAs cannot redirect streams); "
            "stderr is reported empty"
        )
    return out


def _run_inner(
    cfg: Config,
    vm_id: str,
    inner_script: str,
    cred: CredentialSet,
    timeout_ms: int,
    elevated: bool,
    vm_name: str = "",
    session_role: str = "guest",
) -> dict:
    """Run one inner script on the VM identified by the pre-resolved GUID.

    GUID-native: the caller resolved the identity (vmident.resolve, which
    also ran the VM policy) and holds the per-VM lock on the same GUID.

    Takes the pooled path when reuse is enabled and a pool is installed, and the
    per-call path otherwise (issue #21). The two paths produce the same envelope.
    """
    pool = _pooled_pool(cfg)
    if pool is not None:
        pooled = _run_pooled(
            cfg, pool, vm_id, inner_script, cred, timeout_ms, elevated, session_role,
        )
        if pooled is not None:
            if vm_name:
                pooled["vm_name"] = vm_name
            return pooled
    timeout_s = max(30, timeout_ms // 1000 + _GRACE_S)
    try:
        script, stdin = pswindows.compose_remote(
            cfg,
            _host_script(vm_id, inner_script, cred, elevated, cfg).strip(),
            payload_lines=1,
            stdin_b64=pswindows.utf8_b64(cred.password),
        )
        result = pswindows.run_ps(script, timeout_s=timeout_s, stdin_b64=stdin)
    except credentials.CredentialError as exc:
        # Remote-mode host-credential configuration errors are caller
        # configuration, not transport (cubic PR #47 finding).
        return _result_err(cfg, str(exc), "invalid")
    except Exception as exc:  # transport-level failure, redacted by pswindows
        # issue #15: classify truthfully — PowerShellBusy reports busy/retryable
        # instead of a non-retryable transport result; unknown types still
        # default to "transport" inside classify. Late import: a module-level
        # errors import cycles (errors -> media -> lifecycle -> guestexec).
        from . import errors

        return _result_err(cfg, str(exc), errors.classify(exc))

    if result.timed_out:
        return {
            **_result_err(
                cfg,
                f"host timeout after {timeout_s}s; guest execution may still be running",
                "timeout",
            ),
            "timed_out": True,
        }
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "unknown PowerShell error"
        return _result_err(cfg, detail, "transport")

    raw = result.stdout.strip()
    if not raw:
        return _result_err(cfg, "no output from guest", "parse")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return _result_err(cfg, f"guest result JSON parse failed: {exc} | raw: {raw[:200]!r}", "parse")

    if not isinstance(data, dict) or "exit_code" not in data:
        return _result_err(cfg, f"unexpected guest result shape: {raw[:200]!r}", "parse")

    exit_code = data.get("exit_code")
    if exit_code is None:
        return _result_err(cfg, "guest child process produced no exit code", "guest")

    out = _result_ok(cfg, exit_code, data.get("stdout") or "", data.get("stderr") or "", vm_name=vm_name)
    if elevated:
        out["note"] = (
            "elevated run: guest stdout/stderr are merged (RunAs cannot redirect streams); "
            "stderr is reported empty"
        )
    return out


# ---------------------------------------------------------------------------
# public operations
# ---------------------------------------------------------------------------

def guest_run_ps(
    cfg: Config,
    vm_name: str = "",
    script: str = "",
    *,
    timeout_ms: int = 60000,
    elevated: bool = False,
    confirm: bool = False,
    cred: CredentialSet | None = None,
    vm_id: str = "",
    session_role: str = "guest",
    on_timeout: str = "",
) -> dict:
    if (not vm_name and not vm_id) or not script:
        raise ValueError("vm_name (or vm_id) and script are required")
    if cred is None:
        raise ValueError("guest credentials are required")
    if on_timeout not in ("", "job"):
        return {"ok": False,
                "error": 'on_timeout must be "" (default) or "job"',
                "error_class": "invalid"}
    ref = vmident.resolve(cfg, vm_name=vm_name, vm_id=vm_id)
    if on_timeout == "job":
        # issue #133 AC4 (CF-3/PC5/PC9): the script runs EXACTLY ONCE,
        # directly through the managed-job lane — never a synchronous
        # attempt-then-adopt (that double-executes the guest work). This
        # branch sits BEFORE the caller's vm_lock: job_start/run_guest_inner
        # take their own single read lock and vm_lock is non-reentrant.
        if elevated:
            return {"ok": False,
                    "error": ('elevated=True cannot be combined with '
                              'on_timeout="job" (managed jobs do not '
                              'support elevated starts)'),
                    "error_class": "invalid"}
        return _run_ps_job_lane(cfg, ref, script, cred, timeout_ms)
    if elevated:
        policy.require_destructive(cfg, "elevated_exec", confirm, f"run an elevated script on '{ref.name}'")
    with vmlocks.vm_lock(ref.id, mode="read"):
        inner = f"{_LE_RESET}\n{script}\n{_EXIT_PROPAGATION}"
        return _run_inner(
            cfg, ref.id, inner, cred, timeout_ms, elevated,
            vm_name=ref.name, session_role=session_role,
        )


def _run_ps_job_lane(
    cfg: Config, ref: vmident.VMRef, script: str, cred: CredentialSet,
    timeout_ms: int,
) -> dict:
    """on_timeout="job" lane (issue #133): one managed-job execution of the
    inline script (powershell -EncodedCommand, so the wrapper .ps1 carries no
    quoting hazard), waited in-call up to timeout_ms.

    If the job finishes inside the window the caller gets the normal
    success-shaped envelope (exit_code/stdout/stderr, timed_out False) plus
    the job fields; if it is still running at the deadline the caller gets
    ok:true with the hyperv_guest_job_start-shaped handle (promoted:true) —
    the work keeps running and job_status/job_output/job_stop address it by
    job_id. Owner attribution follows the current agent, exactly like
    hyperv_guest_job_start (issue #11 rule)."""
    from dataclasses import replace

    from . import auditlog, guestjobs  # late: module-graph flat, cycle-free

    # Managed-job legs must NOT pin a pooled PS Direct worker for the whole
    # in-call wait: the job outlives this call (that's the point of the
    # promotion), and doing `replace(cfg, psdirect_session_reuse=False)` keeps
    # every other config field (store path, roots, timeouts) unchanged while
    # forcing the per-call leg path for job_start/status/output. A fresh
    # session per short leg also avoids inheriting a worker whose session the
    # caller may invalidate between the start and the follow-up.
    cfg = replace(cfg, psdirect_session_reuse=False)

    if not script.strip():
        return {"ok": False, "error": "script is required",
                "error_class": "invalid"}
    b64 = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    owner = auditlog.current_agent_id()
    # Address by NAME only: job_start re-resolves internally, and the by-id
    # resolve leg (psdirect_vm_target_id, no trailing "$vmTarget") is a
    # DIFFERENT script shape than the by-name resolution — fake transports
    # (and any host that only serves named resolution) cannot answer it.
    # ref.name is already the resolved canonical name (host-derived), so the
    # re-resolve is consistent and adds no caller-input surface.
    started = guestjobs.job_start(
        cfg, vm_name=ref.name, command="powershell.exe",
        args=["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
              "-EncodedCommand", b64],
        cred=cred, timeout_ms=min(int(timeout_ms), 60000),
        owner=owner,
    )
    if not started.get("ok"):
        return started
    handle_fields = {k: started.get(k) for k in
                     ("job_id", "pid", "job_dir", "out_path", "err_path",
                      "exit_path", "started_at", "start_time_ticks")}
    deadline = time.monotonic() + max(0.0, timeout_ms / 1000.0)
    poll_s = 0.5
    while True:
        st = guestjobs.job_status(cfg, started["job_id"], owner=owner)
        status = str(st.get("status") or "")
        if st.get("ok") and status in ("exited", "stopped"):
            out = guestjobs.job_output(cfg, started["job_id"], owner=owner)
            return {
                "ok": True,
                "exit_code": st.get("exit_code"),
                "stdout": out.get("stdout") or "",
                "stderr": out.get("stderr") or "",
                "timed_out": False,
                "truncated": bool(out.get("stdout_truncated")
                                  or out.get("stderr_truncated")),
                "vm_name": ref.name,
                "promoted": True,
                **handle_fields,
            }
        if time.monotonic() >= deadline:
            return {
                "ok": True, "timed_out": False, "promoted": True,
                "vm_name": ref.name,
                **handle_fields,
                "note": ("guest script still running at the deadline; the "
                         "call was promoted to a managed job — poll "
                         "hyperv_guest_job_status / job_output / job_stop "
                         "with this job_id"),
            }
        # Back off between status legs (each is a fresh PowerShell Direct
        # process on this lane): 0.5s doubling to 5s caps the spawn cost for
        # long in-call waits (issue #152 review F-012).
        time.sleep(min(poll_s, max(0.0, deadline - time.monotonic())))
        poll_s = min(5.0, poll_s * 2)


def guest_run(
    cfg: Config,
    vm_name: str = "",
    command: str = "",
    args: list[str] | None = None,
    cwd: str | None = None,
    *,
    timeout_ms: int = 60000,
    elevated: bool = False,
    confirm: bool = False,
    cred: CredentialSet | None = None,
    vm_id: str = "",
    session_role: str = "guest",
) -> dict:
    if (not vm_name and not vm_id) or not command:
        raise ValueError("vm_name (or vm_id) and command are required")
    if cred is None:
        raise ValueError("guest credentials are required")
    ref = vmident.resolve(cfg, vm_name=vm_name, vm_id=vm_id)
    if elevated:
        policy.require_destructive(cfg, "elevated_exec", confirm, f"run '{command}' elevated on '{ref.name}'")

    arg_array = pswindows.ps_native_args(list(args or []))
    invoke = f"& {pswindows.ps_quote(command)} {arg_array}".strip()
    lines = []
    if cwd:
        lines.append("Push-Location")
        lines.append(f"try {{ Set-Location -LiteralPath {pswindows.ps_quote(cwd)} -ErrorAction Stop")
    # Reset stale $LASTEXITCODE AFTER the optional Set-Location and
    # immediately BEFORE the invoke (see _LE_RESET).
    lines.append(_LE_RESET)
    lines.append(invoke)
    if cwd:
        # The tail must sit INSIDE the try: outside it, `$ok = $?` would
        # capture Pop-Location's success (always $true) and a failing command
        # would still exit 0. `exit` inside a try still runs the finally
        # block and preserves the code (verified on PS 5.1).
        lines.append(_EXIT_PROPAGATION)
        lines.append("} finally { Pop-Location }")
    else:
        lines.append(_EXIT_PROPAGATION)
    with vmlocks.vm_lock(ref.id, mode="read"):
        return _run_inner(
            cfg, ref.id, "\n".join(lines), cred, timeout_ms, elevated,
            vm_name=ref.name, session_role=session_role,
        )


LAUNCH_TEMPLATE = r"""$ErrorActionPreference = 'Stop'
$TaskName = '__TASKNAME__'
$StatusPath = Join-Path $env:TEMP ($TaskName + '.json')
$TimeoutSec = __TIMEOUT__
# The interactively logged-on user is discovered with quser. Every Active row
# is collected and the '>' current-session marker is stripped, because the
# marker belongs to the session that RUNS quser (the PowerShell Direct
# remoting session), not to the console session the task must land in. The
# sibling parser uia._parse_quser strips it for exactly this reason.
$Active = @()
try {
    foreach ($qline in (quser 2>$null)) {
        $qrow = ("$qline").TrimStart()
        if ($qrow.StartsWith('>')) { $qrow = $qrow.Substring(1).TrimStart() }
        if ($qrow -match '^(\S+)\s+\S+\s+(\d+)\s+Active') {
            $Active += [pscustomobject]@{ User = $Matches[1]
                                          Session = [int]$Matches[2] }
        }
    }
} catch {
    # A guest with nobody logged on makes the native quser write "No User
    # exists for *" to stderr, and $ErrorActionPreference='Stop' escalates a
    # native command's stderr into a TERMINATING error even with 2>$null
    # (verified live on PS 5.1). That is the no-session case, not a leg
    # failure, so it must reach the refusal below instead of aborting.
    $Active = @()
}
if ($Active.Count -eq 0) {
    Write-Output (@{ ok = $false
        error_class = 'no_interactive_session'
        error = 'no user is logged on interactively' } |
        ConvertTo-Json -Compress)
    return
}
if ($Active.Count -gt 1) {
    # Picking one of several Active sessions would run the command at the
    # highest run level on a desktop the caller did not name. Refuse instead.
    Write-Output (@{ ok = $false
        error_class = 'ambiguous_session'
        error = ('more than one interactive session is active: ' +
                 (($Active | ForEach-Object { $_.User }) -join ', ')) } |
        ConvertTo-Json -Compress)
    return
}
$InteractiveUser = $Active[0].User
$InteractiveSession = $Active[0].Session
$action = New-ScheduledTaskAction -Execute __COMMAND____ARGCLAUSE____WORKDIR__
$principal = New-ScheduledTaskPrincipal -UserId $InteractiveUser -LogonType Interactive -RunLevel Highest
# NO TRIGGER. A -Once trigger ten minutes out re-fires the command if the host
# dies before the cleanup leg (verified live on 10.0.26300: a quick-exit action
# ran again at its trigger). A triggerless task still runs from an explicit
# on-demand start (verified live: triggers=0, and the explicit start ran the
# action), so on-demand start keeps the whole behaviour and the re-fire goes
# away.
try {
    Register-ScheduledTask -TaskName $TaskName -Action $action -Principal $principal -Force | Out-Null
    $LaunchedAt = Get-Date
    Start-ScheduledTask -TaskName $TaskName
    $ObserverPath = Join-Path $env:TEMP ($TaskName + '-observer.ps1')
    Set-Content -LiteralPath $ObserverPath -Value @'
__OBSERVER__
'@ -Encoding UTF8
    $observerArgs = @{ status = $StatusPath; exe = __EXE__;
        session = $InteractiveSession; launched = $LaunchedAt.ToString('o');
        cmdline = __CMDLINE__; timeout_s = $TimeoutSec } | ConvertTo-Json -Compress
    $observerArgs = [Convert]::ToBase64String(
        [Text.Encoding]::UTF8.GetBytes($observerArgs))
    # -ArgumentList joins its elements with spaces WITHOUT quoting, so the path
    # rides pre-quoted (verified live: an unquoted spaced path makes the child
    # exit -196608 without ever running the -File script). The base64 token
    # carries no space, so it needs no quoting.
    $observer = Start-Process -FilePath 'powershell.exe' -PassThru `
        -WindowStyle Hidden -ArgumentList @('-NoProfile', '-NonInteractive',
        '-File', ('"' + $ObserverPath + '"'), $observerArgs)
    $Deadline = (Get-Date).AddSeconds($TimeoutSec)
    $Status = $null
    while (-not $Status -and (Get-Date) -lt $Deadline) {
        if (Test-Path -LiteralPath $StatusPath) {
            try {
                $Status = Get-Content -LiteralPath $StatusPath -Raw |
                    ConvertFrom-Json
            } catch { $Status = $null }
        }
        if (-not $Status) { Start-Sleep -Milliseconds 200 }
    }
    if ($Status -and $Status.ok -and $Status.pid) {
        Write-Output (@{ ok = $true; pid = [int]$Status.pid
            session_id = [int]$Status.session_id } | ConvertTo-Json -Compress)
    } else {
        $msg = 'the started process was not observed within ' + $TimeoutSec + 's'
        Write-Output (@{ ok = $false; error_class = 'not_started'
            error = $msg } | ConvertTo-Json -Compress)
    }
} finally {
    # The guest-side finally closes the race a host leg cannot: the host's
    # cleanup is a SEPARATE leg, so on a launch-leg timeout it can run BEFORE
    # this script reaches Register-ScheduledTask and leave the task stranded.
    # It is deliberately SILENT -- the launch protocol is exactly one JSON
    # object on stdout, and the host's own unregister leg verifies the result.
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false `
        -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $StatusPath, $ObserverPath -Force `
        -ErrorAction SilentlyContinue
}
"""


UNREGISTER_TEMPLATE = r"""$ErrorActionPreference = 'Continue'
Unregister-ScheduledTask -TaskName '__TASKNAME__' -Confirm:$false `
    -ErrorAction SilentlyContinue
# VERIFY the removal. Unregister-ScheduledTask with -ErrorAction
# SilentlyContinue swallows every non-terminating failure, so an unconditional
# ok=true would report a successful cleanup for a task that is still
# registered and armed.
$left = Get-ScheduledTask -TaskName '__TASKNAME__' -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $env:TEMP ('__TASKNAME__' + '.json')), `
    (Join-Path $env:TEMP ('__TASKNAME__' + '-observer.ps1')) `
    -Force -ErrorAction SilentlyContinue
if ($left) {
    Write-Output (@{ ok = $false; unregistered = $false
        error = 'the one-shot task survived Unregister-ScheduledTask' } |
        ConvertTo-Json -Compress)
} else {
    Write-Output (@{ ok = $true; unregistered = $true } |
        ConvertTo-Json -Compress)
}
"""

#: The cleanup leg's own budget. The caller's ``timeout_ms`` bounds the
#: launch leg; re-using it for the cleanup leg lets one call occupy twice
#: the documented per-call timeout, while slicing the remaining budget
#: would starve cleanup exactly when the launch timed out.
_CLEANUP_TIMEOUT_MS = 15000

_TASK_PREFIX = "hyperv-mcp-interactive-"

#: The observer one interactive launch leg starts to read the started process
#: back. Its inputs ride as ONE base64 token (a path or a timestamp containing
#: a space splits a -ArgumentList element, and a single-quoted JSON token loses
#: its quotes twice through PowerShell's own -File argument parser).
_INTERACTIVE_OBSERVER = r"""$ErrorActionPreference = 'SilentlyContinue'
$cfg = ([Text.Encoding]::UTF8.GetString(
    [Convert]::FromBase64String([string]$args[0]))) | ConvertFrom-Json
$StatusPath = [string]$cfg.status
$Exe = [string]$cfg.exe
$CmdLine = [string]$cfg.cmdline
$SessionId = [int]$cfg.session
$LaunchedAt = [DateTime]$cfg.launched
$TimeoutSec = [int]$cfg.timeout_s
$Deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
$Found = $null
while ($null -eq $Found -and [DateTime]::UtcNow -lt $Deadline) {
    # The WQL filter carries only the NUMERIC session id, so no caller-derived
    # text is ever concatenated into a query string (a quote in an executable
    # name is invalid WQL, and a crafted one steers the filter at another
    # process -- both verified live). The name match runs client-side.
    $Found = Get-CimInstance Win32_Process -Filter ("SessionId=" + $SessionId) |
        Where-Object { $_.CreationDate -ge $LaunchedAt -and (
            $_.Name -eq $Exe -or
            ($_.CommandLine -and $_.CommandLine -like ("*" + $CmdLine + "*"))) } |
        Sort-Object CreationDate |
        Select-Object -First 1
    if ($null -eq $Found) { Start-Sleep -Milliseconds 200 }
}
if ($null -ne $Found) {
    Set-Content -LiteralPath $StatusPath -Value (
        (@{ ok = $true; pid = [int]$Found.ProcessId;
            session_id = [int]$Found.SessionId } |
         ConvertTo-Json -Compress)) -Encoding UTF8
} else {
    Set-Content -LiteralPath $StatusPath -Value (
        (@{ ok = $false; error_class = 'not_started' } |
         ConvertTo-Json -Compress)) -Encoding UTF8
}
"""

#: Every placeholder the launch template carries. Substitution is ONE pass with
#: a callback, so caller-supplied text inserted early can never be rewritten by
#: a later pass (a cwd containing __COMMAND__ used to be rewritten after
#: ps_quote had already closed its literal, which put the command outside the
#: quoting as a second top-level statement).
_LAUNCH_PLACEHOLDERS = (
    "__TASKNAME__", "__TIMEOUT__", "__WORKDIR__", "__COMMAND__",
    "__ARGCLAUSE__", "__EXE__", "__CMDLINE__", "__OBSERVER__",
)
_LAUNCH_TOKEN_RE = re.compile(
    "(" + "|".join(re.escape(p) for p in _LAUNCH_PLACEHOLDERS) + ")")


def _interactive_launch_script(task_name: str, command: str,
                               args: list[str] | None, cwd: str | None,
                               timeout_s: int) -> str:
    """The guest script one interactive launch leg runs.

    It discovers the interactively logged-on user, registers a one-shot
    scheduled task with an INTERACTIVE principal for that user (the ``uia.py``
    helper-task precedent, generalized to an arbitrary command), runs it, and
    reports the started process id and the session it runs in.

    The ``no_interactive_session`` refusal is emitted BEFORE the first
    ``Register-ScheduledTask`` statement, so the no-session path can never
    reach registration.

    The task action carries the command and its arguments directly, because a
    task action is what puts the process on the interactive desktop.
    ``New-ScheduledTaskAction``'s ``-Argument`` and ``-WorkingDirectory``
    parameters are ``System.String`` -- an array or a ``$null`` throws in
    PowerShell 5.1 -- so the arguments ride as ONE quoted string and the
    working directory is omitted when none was supplied.

    The task is registered WITHOUT a trigger: ``Start-ScheduledTask`` runs it
    on demand, and a ``-Once`` trigger ten minutes out would re-fire the
    command if the host died before the cleanup leg.
    """
    # Strip surrounding quotes before taking the basename, so a caller that
    # passes a quoted path does not synthesize a name Windows never creates.
    exe = command.strip().strip('"').replace("\\", "/").rsplit("/", 1)[-1]
    if "." not in exe:
        exe += ".exe"
    # One quoted argument string: the task scheduler hands the whole string to
    # CreateProcess, so each argument is quoted and they are space-joined.
    # The -Argument parameter is OMITTED when there are no arguments, because
    # PowerShell 5.1 rejects an empty string for it ("Cannot validate argument
    # on parameter 'Argument'. The argument is null or empty.").
    # ONE CreateProcess command line, delivered as ONE quoted PowerShell
    # string. `New-ScheduledTaskAction -Argument` is System.String: passing
    # several quoted tokens makes PowerShell treat the later ones as extra
    # POSITIONAL arguments ("A positional parameter cannot be found that
    # accepts argument 'arg2'") or, without a cwd, silently bind the second
    # one as the working directory. Verified live in PowerShell 5.1.
    arg_clause = ""
    if args:
        arg_clause = " -Argument " + pswindows.ps_quote(
            subprocess.list2cmdline(args))
    work = (" -WorkingDirectory " + pswindows.ps_quote(cwd)) if cwd else ""
    # ONE pass over the template. The observer body rides in the substitution
    # map, so the token that names it is replaced by the body itself and no
    # later pass can put the token back.
    values = {
        "__TASKNAME__": task_name,
        "__TIMEOUT__": str(int(timeout_s)),
        "__WORKDIR__": work,
        "__COMMAND__": pswindows.ps_quote(command),
        "__ARGCLAUSE__": arg_clause,
        "__EXE__": pswindows.ps_quote(exe),
        "__CMDLINE__": pswindows.ps_quote(command),
        "__OBSERVER__": _INTERACTIVE_OBSERVER.strip(chr(10)),
    }
    # Every token the TEMPLATE carries must be substituted exactly once. The
    # result is NOT re-scanned for tokens, because a caller-supplied argument
    # may legitimately contain one -- that is the whole point of the single
    # pass, and it is what the substitution-order pin checks.
    tokens = _LAUNCH_TOKEN_RE.findall(LAUNCH_TEMPLATE)
    missing = [p for p in _LAUNCH_PLACEHOLDERS if p not in tokens]
    assert not missing, f"the launch template does not carry: {missing}"
    text, n = _LAUNCH_TOKEN_RE.subn(lambda m: values[m.group(1)], LAUNCH_TEMPLATE)
    assert n == len(tokens), (
        f"the launch template carries {len(tokens)} placeholders but "
        f"{n} were substituted")
    assert "-EncodedCommand" not in text, (
        "the observer must not be invoked through -EncodedCommand")
    return text


def _interactive_unregister_script(task_name: str) -> str:
    """The cleanup leg: unregister the EXACT one-shot task the launch named."""
    return UNREGISTER_TEMPLATE.replace("__TASKNAME__", task_name)


def start_interactive(
    cfg: Config,
    vm_name: str = "",
    command: str = "",
    args: list[str] | None = None,
    cwd: str | None = None,
    *,
    timeout_ms: int = 60000,
    confirm: bool = False,
    cred: CredentialSet | None = None,
    vm_id: str = "",
) -> dict:
    """Launch a GUI process into the guest's INTERACTIVE session.

    PowerShell Direct runs every guest leg in the remoting logon session, so a
    process started there never appears on the console desktop and neither
    console input nor the UI Automation helper can reach it (issue #128). This
    registers a one-shot scheduled task with an INTERACTIVE principal for the
    currently logged-on user, runs it, reads the started process id and its
    session id back, and unregisters the task on EVERY path.

    The launch sits behind the same destructive category and confirmation
    semantics as the other process-starting tools' elevated path, because the
    task runs with the interactive user's highest run level.
    """
    if (not vm_name and not vm_id) or not command:
        raise ValueError("vm_name (or vm_id) and command are required")
    if cred is None:
        raise ValueError("guest credentials are required")
    # POLICY FIRST: a refusal must reach the caller before the VM is resolved,
    # so no host PowerShell leg of any kind runs (issue #128 AC4).
    policy.require_destructive(
        cfg, "elevated_exec", confirm,
        f"start '{command}' in the interactive session of "
        f"'{vm_name or vm_id}'")
    ref = vmident.resolve(cfg, vm_name=vm_name, vm_id=vm_id)
    import uuid as _uuid

    task_name = f"{_TASK_PREFIX}{_uuid.uuid4().hex}"
    timeout_s = max(5, timeout_ms // 1000)
    launch_inner = _interactive_launch_script(
        task_name, command, args, cwd, timeout_s)
    unregister_inner = _interactive_unregister_script(task_name)

    out: dict = {}
    attempted = False
    try:
        attempted = True
        try:
            with vmlocks.vm_lock(ref.id, mode="read"):
                result = _run_inner(
                    cfg, ref.id, launch_inner, cred, timeout_ms, False,
                    vm_name=ref.name, session_role="guest",
                )
        except Exception as exc:  # an exception that ESCAPES _run_inner
            # issue #128 AC3: convert it host-side to an envelope. The task
            # may already be registered in the guest, so the finally below
            # still drives the cleanup leg.
            from . import errors

            out = _result_err(cfg, str(exc), errors.classify(exc))
        else:
            out = dict(result)
        if out.get("ok"):
            try:
                protocol = json.loads(out.get("stdout") or "")
            except (json.JSONDecodeError, TypeError):
                protocol = None
            if isinstance(protocol, dict) and protocol.get("ok"):
                for key in ("stdout", "stderr", "exit_code"):
                    out.pop(key, None)
                # Shape-check before the int() coercion: a pid-less (or
                # float) ok protocol used to raise ValueError out of this
                # function, losing the unregistered/cleanup_error fields the
                # finally had already assembled.
                try:
                    out["pid"] = int(str(protocol.get("pid")))
                    out["session_id"] = int(str(protocol.get("session_id")))
                except (TypeError, ValueError):
                    out = _result_err(
                        cfg, "the launch protocol answered no usable pid",
                        "not_started")
            else:
                klass = ((protocol or {}).get("error_class")
                         if isinstance(protocol, dict) else None) or "not_started"
                detail = ((protocol or {}).get("error")
                          if isinstance(protocol, dict) else None) or (
                    out.get("stdout") or "the launch protocol answered no pid")
                out = _result_err(cfg, detail, klass)
        else:
            for key in ("stdout", "stderr", "exit_code"):
                out.pop(key, None)
    finally:
        # CLEANUP ON EVERY PATH. A guest-side finally alone is not enough: a
        # launch leg that dies in transport (or an exception that escapes
        # _run_inner outright) would strand the one-shot task. The one outcome
        # that proves nothing was registered is the no_interactive_session
        # refusal, which the guest emits before Register-ScheduledTask.
        # No `return` lives in this block (B012): the envelope is assembled
        # here and returned by the caller below, so an exception raised by the
        # cleanup leg can never silence the launch's own answer.
        if attempted and out.get("error_class") != "no_interactive_session":
            try:
                with vmlocks.vm_lock(ref.id, mode="read"):
                    # A FIXED budget, not the caller's timeout_ms: the launch
                    # leg already consumed its own, and re-using it lets one
                    # call occupy twice the documented per-call timeout. Slicing
                    # the REMAINING budget instead would starve cleanup exactly
                    # when the launch timed out, leaving tasks registered more
                    # often -- so the cleanup leg keeps its own small floor.
                    cleanup = _run_inner(
                        cfg, ref.id, unregister_inner, cred,
                        _CLEANUP_TIMEOUT_MS, False,
                        vm_name=ref.name, session_role="guest",
                    )
                ack = None
                if cleanup.get("ok"):
                    try:
                        ack = json.loads(cleanup.get("stdout") or "")
                    except (json.JSONDecodeError, TypeError):
                        ack = None
                if (cleanup.get("ok") and isinstance(ack, dict)
                        and ack.get("ok")):
                    # A launch leg that timed out leaves the guest script
                    # running past this ack, so "unregistered" can only be
                    # claimed when the launch leg actually answered.
                    out["unregistered"] = bool(
                        out.get("ok") and not out.get("timed_out"))
                else:
                    out["unregistered"] = False
                    out["cleanup_error"] = _truncate(pswindows.redact(
                        str(cleanup.get("error")
                            or (ack or {}).get("error")
                            or cleanup.get("stdout")
                            or "the cleanup leg reported no acknowledgement")),
                        cfg.max_output_bytes)[0]
            except Exception as exc:  # never hide an already-started process
                out["unregistered"] = False
                out["cleanup_error"] = _truncate(pswindows.redact(str(exc)),
                                                 cfg.max_output_bytes)[0]
        elif attempted:
            out["unregistered"] = True
    return out

def victim_run_ps(
    cfg: Config,
    vm_name: str = "",
    script: str = "",
    *,
    timeout_ms: int = 60000,
    cred: CredentialSet | None = None,
    vm_id: str = "",
) -> dict:
    if cred is None:
        raise ValueError("victim credentials are required")
    if (not vm_name and not vm_id) or not script:
        raise ValueError("vm_name (or vm_id) and script are required")
    ref = vmident.resolve(cfg, vm_name=vm_name, vm_id=vm_id)
    with vmlocks.vm_lock(ref.id, mode="read"):
        inner = f"{_LE_RESET}\n{script}\n{_EXIT_PROPAGATION}"
        return _run_inner(
            cfg, ref.id, inner, cred, timeout_ms, elevated=False,
            vm_name=ref.name, session_role="victim",
        )


def victim_run(
    cfg: Config,
    vm_name: str = "",
    command: str = "",
    args: list[str] | None = None,
    cwd: str | None = None,
    *,
    timeout_ms: int = 60000,
    cred: CredentialSet | None = None,
    vm_id: str = "",
) -> dict:
    if cred is None:
        raise ValueError("victim credentials are required")
    if (not vm_name and not vm_id) or not command:
        raise ValueError("vm_name (or vm_id) and command are required")
    # guest_run resolves once (VM policy included) — no double resolution.
    # The victim role rides the delegation so the pooled session key stays
    # victim-separated from an admin session on the same VM/profile (issue
    # #30, pinned by C19/C27).
    return guest_run(
        cfg, vm_name, command, args, cwd,
        timeout_ms=timeout_ms, elevated=False, confirm=False, cred=cred, vm_id=vm_id,
        session_role="victim",
    )
