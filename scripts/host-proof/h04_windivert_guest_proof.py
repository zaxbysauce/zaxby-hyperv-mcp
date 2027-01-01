"""Physical-guest h04 capture for issue #176 / #105 AC6.

Runs the REAL production path against the real W11 disposable guest:
  build_service -> WinDivertBackend -> WinDivertAgentClient -> _GuestTransport
  -> guest_run_ps (PowerShell Direct) -> in-guest netfault_agent.ps1
  -> WinDivert 2.2.0 loopback-TCP drop fixture.

Captures the seven AC1 evidence fields plus the numeric coherence legs and the
generation-handover (stale-clear) leg, and writes the markdown doc, the evidence
JSON and the bound external transcript that tests/unit/test_host_proof_evidence.py
validates for #176.

Usage:
  python scripts/host-proof/h04_windivert_guest_proof.py --password <pw> --windivert-dir DIR

DIR must hold WinDivert.dll and WinDivert64.sys (WinDivert 2.2.0 amd64).
"""
import argparse
import base64
import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "src"))

VM = "W11"
AGENT_SRC = REPO / "src" / "hyperv_mcp" / "guest" / "netfault_agent.ps1"
DROLOOP_SRC = HERE / "h04-droploop.ps1"
ECHO_SRC = HERE / "h04-echoloop.ps1"
TEMPLATE_ID = "loopback-tcp"
GUEST_ID = VM
FIXTURE_ID = "synthetic-vb"
OWNER = "h04-capture"
ECHO_PORT = 17001
GUEST_DIR = r"C:\ProgramData\HyperV-Mcp"
TRANSCRIPT: list[str] = []


def agent_version() -> str:
    """Observe the in-guest agent version from the pushed agent source instead of
    hard-coding it (review FC-4). netfault_agent.ps1 declares $Version = 'x.y.z'."""
    for line in AGENT_SRC.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("$Version"):
            val = line.split("=", 1)[1].strip().strip("'\"")
            if val:
                return val
    raise SystemExit("could not observe netfault_agent.ps1 $Version")


def note(line: str) -> None:
    # rstrip so guest_ps output (which carries a trailing newline) cannot desync
    # the transcript file line from the evidence-JSON transcript entry.
    TRANSCRIPT.append(line.rstrip())
    print(line, flush=True)


def redact_invocation(argv: list[str]) -> str:
    # R41/R43: redact every supplied password value for every argument form
    # (--password VALUE and --password=VALUE), including repeated options that
    # carry distinct values, before the invocation is logged or persisted. The
    # scan is positional, so a password value that is also a substring of
    # another argument is not over-redacted.
    out: list[str] = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--password" and i + 1 < len(argv):
            out.append("--password")
            out.append("***")
            i += 2
        elif tok.startswith("--password="):
            out.append("--password=***")
            i += 1
        else:
            out.append(tok)
            i += 1
    return " ".join(out)


def sha256(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def authsig(path) -> tuple[str, str]:
    """Return (status, signer_subject) from a real Get-AuthenticodeSignature check."""
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"$s = Get-AuthenticodeSignature -LiteralPath '{Path(path)}'; "
         f"'{{0}}|{{1}}' -f [string]$s.Status, "
         f"[string]$(if ($s.SignerCertificate) {{ $s.SignerCertificate.Subject }} else {{ '' }})"],
        capture_output=True, text=True).stdout.strip()
    if "|" in out:
        status, signer = out.split("|", 1)
        return status, signer
    return "Unknown", ""


def host_os_version() -> str:
    """R33: observed host OS caption + build number, retained with the capture."""
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "$os = Get-CimInstance Win32_OperatingSystem; "
         "'{0} build {1}' -f $os.Caption, $os.BuildNumber"],
        capture_output=True, text=True, timeout=60).stdout.strip()
    return out or "unknown"


def b64(path) -> str:
    return base64.b64encode(Path(path).read_bytes()).decode()


def b64s(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _cfg(state_db: str):
    from hyperv_mcp.config import Config
    cfg = Config(allowed_vm_patterns=["*"], state_db_path=state_db)
    cfg.destructive.network_fault = True
    cfg.destructive.elevated_exec = True
    # R9: the VM-removal leg drives the real media.vm_remove lifecycle, which
    # gates on the vm_remove destructive category.
    cfg.destructive.vm_remove = True
    return cfg


def guest_ps(script: str, cred, timeout: int = 120, elevated: bool = True) -> str:
    # R34: retain the actual guest command in the bound command transcript as an
    # escaped JSON string, so every original byte (including line breaks and
    # whitespace inside strings) is preserved and a reader can reconstruct it.
    note("guest_cmd: " + json.dumps(script))
    from hyperv_mcp.guestexec import guest_run_ps
    out = guest_run_ps(_cfg(r"D:\AgentTemp\h04-guestexec.sqlite"), VM, script,
                       cred=cred, timeout_ms=timeout * 1000, elevated=elevated,
                       confirm=True)
    if not out.get("ok"):
        raise RuntimeError(f"guest ps failed: {out}")
    return out.get("stdout", "")


def push_file(local_path: Path, guest_path: str, user: str, password: str) -> None:
    """Push a local file into the guest over PowerShell Direct.

    The base64 is computed INSIDE the spawned PowerShell and passed as an
    Invoke-Command -ArgumentList object, so the host command line stays small
    (guest_run_ps embeds the script in the command line and hits WinError 206
    for payloads over ~32 KB)."""
    ps = (
        "$ErrorActionPreference='Stop';"
        f"$c=New-Object System.Management.Automation.PSCredential('{user}',"
        "(ConvertTo-SecureString $env:H04PW -AsPlainText -Force));"
        f"$b=[Convert]::ToBase64String([IO.File]::ReadAllBytes('{local_path}'));"
        f"Invoke-Command -VMName {VM} -Credential $c -ScriptBlock "
        "{{ param($b,$gp) [IO.File]::WriteAllBytes($gp,[Convert]::FromBase64String($b)) }} "
        f"-ArgumentList $b,'{guest_path}'"
    )
    env = dict(os.environ)
    env["H04PW"] = password
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                       capture_output=True, text=True, env=env, timeout=180)
    if r.returncode != 0:
        raise RuntimeError(f"push_file {local_path.name} failed: {r.stderr.strip()}")


_GUEST = {"user": "", "pass": ""}


def guest_nb(body: str) -> str:
    """Run a script block in the guest over PowerShell Direct WITHOUT waiting.

    The guest_run_ps elevated/normal bodies both Start-Process -Wait, which
    blocks on a process that never exits. Use this to launch the detached
    infinite-loop processes (echo listener, drop loop)."""
    ps = (
        "$ErrorActionPreference='Stop';"
        f"$c=New-Object System.Management.Automation.PSCredential('{_GUEST['user']}',"
        "(ConvertTo-SecureString $env:H04PW -AsPlainText -Force));"
        f"$r=Invoke-Command -VMName {VM} -Credential $c -ScriptBlock {{ {body} }};"
        "$r | Out-String"
    )
    env = dict(os.environ)
    env["H04PW"] = _GUEST["pass"]
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                       capture_output=True, text=True, env=env, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f"guest_nb failed: {r.stderr.strip()}")
    return r.stdout


def wait_heartbeat(timeout: int = 300) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-VMIntegrationService -VMName {VM} -ErrorAction SilentlyContinue | "
             f"Where-Object Name -eq 'Heartbeat').PrimaryStatusDescription"],
            capture_output=True, text=True)
        if "OK" in r.stdout:
            note("heartbeat: OK")
            return
        time.sleep(8)
    raise RuntimeError("heartbeat never reached OK")


def mkcred(user: str, password: str):
    from hyperv_mcp.credentials import CredentialSet
    return CredentialSet(username=user, password=password, source="inline")


def build_service(environ: dict[str, str], state_db: str):
    from hyperv_mcp.networkfault import build_service
    cfg = _cfg(state_db)
    cfg.network_fault.windivert_templates = {
        TEMPLATE_ID: {
            "guest_id": GUEST_ID,
            "fixture_id": FIXTURE_ID,
            "bounded": True,
            "approved": True,
        },
    }
    return build_service(cfg, environ=environ)


_PROBE_SCRIPT = r"""
$port=17001
$lat=@(); $timeouts=0; $errors=0; $samples=0
for($i=0;$i -lt 7;$i++){
  $samples++
  $sw=[Diagnostics.Stopwatch]::StartNew()
  $c=New-Object Net.Sockets.TcpClient
  $outcome='ok'
  try{
    $iar=$c.BeginConnect('127.0.0.1',$port,$null,$null)
    if($iar.AsyncWaitHandle.WaitOne(1500)){
      $c.EndConnect($iar)
      $st=$c.GetStream()
      $b=New-Object byte[] 64
      [void]$st.Write([Text.Encoding]::ASCII.GetBytes("ping"+[char]10),0,5)
      $rb=New-Object byte[] 64
      $n=$st.Read($rb,0,64)
      if($n -le 0){ $outcome='error' }
    } else {
      $outcome='timeout'
    }
  }catch{ $outcome='error' }
  $c.Close()
  $sw.Stop()
  $ms=$sw.Elapsed.TotalMilliseconds
  if($outcome -eq 'ok'){ $lat+=$ms }
  elseif($outcome -eq 'timeout'){ $timeouts++; $lat+=$ms }
  else{ $errors++ }
}
$mean=0; if($lat.Count -gt 0){ $mean=[math]::Round(($lat|Measure-Object -Average).Average,2) }
$ok=($timeouts -eq 0 -and $errors -eq 0 -and $lat.Count -eq $samples)
"PROBE ok=$([string]$ok) latency=$mean timeouts=$timeouts errors=$errors samples=$samples"
"""


def probe_guest(cred) -> dict:
    """Return {ok, latency, timeouts, errors, samples}. latency is the mean over
    samples that produced a result (valid echoes plus connect-timeout samples);
    ok is true only when every sample was a valid echo (no timeouts, no errors)."""
    out = guest_ps(_PROBE_SCRIPT, cred, timeout=90)
    line = [ln.strip() for ln in out.splitlines() if ln.strip().startswith("PROBE")]
    if not line:
        raise RuntimeError(f"probe produced no PROBE line: {out!r}")
    fields = dict(p.split("=", 1) for p in line[0].split()[1:])
    return {"ok": fields["ok"] == "True", "latency": float(fields["latency"]),
            "timeouts": int(fields["timeouts"]), "errors": int(fields["errors"]),
            "samples": int(fields["samples"])}


def endpoint_products(cred) -> str:
    """Return endpoint-protection products observed in the guest, or an unverified
    marker. The endpoint-security compatibility claim is bound to this observed
    product instead of a hard-coded constant (review R3)."""
    out = guest_ps(
        "$av=@(); try { $av += Get-CimInstance -Namespace root/SecurityCenter2 "
        "-ClassName AntiVirusProduct -ErrorAction Stop | "
        "ForEach-Object { [string]$_.displayName } } catch { }; "
        "$fw=@(); try { $fw += Get-CimInstance -Namespace root/SecurityCenter2 "
        "-ClassName FirewallProduct -ErrorAction Stop | "
        "ForEach-Object { [string]$_.displayName } } catch { }; "
        "$def='unavailable'; $rts='unavailable'; $aps='unavailable'; "
        "try { $s=Get-MpComputerStatus -ErrorAction Stop; "
        "$def=[string]$s.AMServiceEnabled; $rts=[string]$s.RealTimeProtectionEnabled; "
        "$aps=[string]$s.AMProductState } catch { }; "
        "'av=[' + ($av -join ';') + '] fw=[' + ($fw -join ';') + '] defender=' + $def "
        "+ ' realtime=' + $rts + ' amproduct=' + $aps",
        cred, timeout=30)
    line = [ln.strip() for ln in out.splitlines() if ln.strip().startswith("av=")]
    if not line:
        return "endpoint products unverified (SecurityCenter2 query returned nothing)"
    return line[0]


def watchdog_state(cred) -> str:
    """Return the guest lease-watchdog scheduled task State, or '' when absent."""
    return guest_ps("Get-ScheduledTask -TaskName 'HyperV-Mcp-NetworkFault-Watchdog' "
                    "-ErrorAction SilentlyContinue | Select-Object -ExpandProperty State",
                    cred, timeout=20).strip()


def reset_fault_state(cred, service, path_key: str) -> None:
    """Drop the host-side profile row and reset the guest agent's fault state so a
    fresh production apply starts from clean (no stale generation / quarantine)."""
    store = service._store()
    with store.transaction():
        store._connect().execute(
            "DELETE FROM network_fault_profiles WHERE backend_id = ? AND path_key = ?",
            ("windivert", path_key))
    guest_ps(
        f"Remove-Item '{GUEST_DIR}\\network-fault-state.json' -ErrorAction SilentlyContinue;"
        f"Unregister-ScheduledTask -TaskName 'H04-Drop' -Confirm:$false -ErrorAction SilentlyContinue;"
        f"Unregister-ScheduledTask -TaskName 'HyperV-Mcp-NetworkFault-Watchdog' "
        f"-Confirm:$false -ErrorAction SilentlyContinue;"
        f"Get-CimInstance Win32_Process | Where-Object {{$_.CommandLine -match 'droploop'}} |"
        f"ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }};"
        f"'fault-state-reset'", cred)


def droploop_count(cred) -> int:
    """Number of live guest droploop (filter-owning) processes."""
    out = guest_ps("(Get-CimInstance Win32_Process | "
                   "Where-Object { $_.CommandLine -match 'droploop' } | "
                   "Measure-Object).Count", cred, timeout=20).strip()
    try:
        return int(out)
    except ValueError:
        return -1


def guest_state_field(cred, field: str) -> str:
    """Read one field from the guest agent's fault state file, '' when absent."""
    out = guest_ps(
        f"if (Test-Path '{GUEST_DIR}\\network-fault-state.json') "
        f"{{ [string](Microsoft.PowerShell.Utility\\ConvertFrom-Json "
        f"(Get-Content -Raw '{GUEST_DIR}\\network-fault-state.json')).{field} }} "
        f"else {{ '' }}", cred, timeout=20).strip()
    return out


def guest_boot_id(cred) -> str:
    """Guest boot identity (OS LastBootUpTime, ISO-8601 round-trip). It advances
    across a real reboot, so a before/after comparison establishes that the guest
    actually rebooted (review R15)."""
    return guest_ps("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime"
                    ".ToString('o')", cred, timeout=20).strip()


_RENEWER_SRC = r"""
$ErrorActionPreference = 'Stop'
$dir = 'C:\ProgramData\HyperV-Mcp'
# Resident lease-maintaining agent: renews the managed fault's bounded lease by
# invoking the guest agent's read_filter every 15s. Terminating this process is
# the agent-loss event; the guest lease watchdog then recovers (review R7).
while ($true) {
  try { & "$dir\netfault_agent.ps1" -Method read_filter -Payload '{"ttl_s":60}' | Out-Null } catch {}
  Start-Sleep -Seconds 15
}
"""


def start_renewer(cred) -> None:
    """Push and launch the resident lease-maintaining agent in the guest."""
    guest_ps(f"[IO.File]::WriteAllBytes('{GUEST_DIR}\\renewer.ps1',"
             f"[Convert]::FromBase64String('{b64s(_RENEWER_SRC)}'))", cred)
    guest_ps(f"Remove-Item '{GUEST_DIR}\\renewer.ps1.log' -ErrorAction SilentlyContinue", cred)
    launch_detached("renewer.ps1")
    time.sleep(3)


def renewer_count(cred) -> int:
    """Number of live guest lease-maintaining (renewer) processes."""
    out = guest_ps("(Get-CimInstance Win32_Process | "
                   "Where-Object { $_.CommandLine -match 'renewer' } | "
                   "Measure-Object).Count", cred, timeout=20).strip()
    try:
        return int(out)
    except ValueError:
        return -1


def kill_renewer(cred) -> None:
    """Terminate the resident lease-maintaining agent (the agent-loss event)."""
    guest_ps("Get-CimInstance Win32_Process | "
             "Where-Object { $_.CommandLine -match 'renewer' } | "
             "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; "
             "'renewer-terminated'", cred)
    time.sleep(1)


def _fixture_script() -> str:
    # The readback generation must be the generation the agent actually applied, not
    # a constant: netfault_agent.ps1 compares the fixture readback generation to the
    # requested generation and throws on mismatch, so a hardcoded 1 makes every
    # re-apply (generation > 1) read back as a different generation and fail. The
    # fixture reads the live generation from the agent's own state file.
    return r"""
param([string]$Action,[string]$FixtureId)
$ErrorActionPreference='Stop'
if ($FixtureId -ne 'synthetic-vb') { throw 'fixture id mismatch' }
$dir='C:\ProgramData\HyperV-Mcp'
function Get-Gen {
  $g=1
  if (Test-Path "$dir\network-fault-state.json") {
    try { $g=[int](Microsoft.PowerShell.Utility\ConvertFrom-Json (Get-Content -Raw "$dir\network-fault-state.json")).generation } catch {}
  }
  return $g
}
if ($Action -eq 'Apply') {
  Remove-Item "$dir\drop-stop","$dir\drop-alive","$dir\drop-heartbeat" -ErrorAction SilentlyContinue
  $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -File $dir\droploop.ps1"
  Register-ScheduledTask -TaskName 'H04-Drop' -Action $a -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
  Start-ScheduledTask -TaskName 'H04-Drop'
  $alive=$false
  for($k=0;$k -lt 40;$k++){ Start-Sleep -Milliseconds 100; if(Test-Path "$dir\drop-alive"){$alive=$true;break} }
  @{installed=$alive;pass_through=(-not $alive);generation=(Get-Gen)}|ConvertTo-Json -Compress
} elseif ($Action -eq 'Clear') {
  Stop-ScheduledTask -TaskName 'H04-Drop' -ErrorAction SilentlyContinue
  Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'droploop' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  New-Item -ItemType File -Path "$dir\drop-stop" -Force | Out-Null
  Remove-Item "$dir\drop-alive","$dir\drop-heartbeat" -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 300
  @{cleared=$true;installed=$false;pass_through=$true;generation=(Get-Gen)}|ConvertTo-Json -Compress
} else {
  $installed=Test-Path "$dir\drop-alive"
  @{installed=[bool]$installed;pass_through=(-not $installed);generation=(Get-Gen)}|ConvertTo-Json -Compress
}
"""


def reset_drop_state(cred) -> None:
    guest_ps(
        f"Remove-Item '{GUEST_DIR}\\drop-alive','{GUEST_DIR}\\drop-stop',"
        f"'{GUEST_DIR}\\drop-heartbeat' -ErrorAction SilentlyContinue", cred)


def kill_droploops(cred) -> None:
    """Stop every guest droploop process and set the stop marker."""
    guest_ps(
        f"Get-CimInstance Win32_Process | Where-Object {{$_.CommandLine -match 'droploop'}} |"
        f"ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }};"
        f"New-Item -ItemType File -Path '{GUEST_DIR}\\drop-stop' -Force | Out-Null", cred)
    time.sleep(1)


def launch_detached(script_name: str) -> None:
    """Start a guest script as a fully detached process via Win32_Process.Create.

    Start-Process inside Invoke-Command -VMName dies with the remoting session;
    Win32_Process.Create parents the process to WMI so it survives the session."""
    guest_nb(
        "$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{"
        f"CommandLine = \"powershell.exe -NoProfile -NonInteractive -Command & '{GUEST_DIR}\\{script_name}' *>> '{GUEST_DIR}\\{script_name}.log'\";"
        f"CurrentDirectory = '{GUEST_DIR}'}};"
        "Start-Sleep -Seconds 3;"
        "'create='+[string]$r.ReturnValue+' pid='+[string]$r.ProcessId"
    )


def start_drop(cred) -> None:
    kill_droploops(cred)
    reset_drop_state(cred)
    launch_detached("droploop.ps1")
    time.sleep(2)


def stop_drop(cred) -> None:
    kill_droploops(cred)


def start_echo(cred) -> None:
    """Launch the guest echo listener once, then poll for its alive marker."""
    guest_nb("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'echoloop' } "
             "| ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }")
    guest_ps(f"Remove-Item '{GUEST_DIR}\\echo-alive' -ErrorAction SilentlyContinue", cred, timeout=15)
    time.sleep(1)
    launch_detached("echoloop.ps1")
    deadline = time.time() + 30
    while time.time() < deadline:
        time.sleep(2)
        out = guest_ps(f"if(Test-Path '{GUEST_DIR}\\echo-alive'){{'alive'}}else{{'dead'}}",
                       cred, timeout=15)
        if "alive" in out:
            note("echo_listener: up")
            return
    raise RuntimeError("echo listener never came up")


def wait_echo(cred, timeout: int = 30) -> None:
    """Poll the guest-internal echo port until it accepts a connection."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = guest_ps(
            "try{ $c=New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1',17001);"
            "$c.Close(); 'up' }catch{ 'down' }", cred, timeout=15)
        if "up" in out:
            note("echo_ready: 127.0.0.1:17001 accepting")
            return
        time.sleep(2)
    raise RuntimeError("echo listener never came up")


#: Official WinDivert 2.2.0 distribution, variant C — the variant whose kernel
#: driver is Authenticode-signed by Ars Nova Systems, matching the captured
#: package. The user-mode DLL is byte-identical across variants A/B/C.
OFFICIAL_WINDIVERT_C_URL = ("https://github.com/basil00/WinDivert/releases/download/"
                            "v2.2.0/WinDivert-2.2.0-C.zip")


def official_x64_hashes() -> tuple[str, str]:
    """Download the official WinDivert 2.2.0-C release and return the SHA-256 of its
    x64 WinDivert.dll and WinDivert64.sys, so the captured package can be verified
    byte-identical to the official distribution (review R16)."""
    req = urllib.request.Request(OFFICIAL_WINDIVERT_C_URL, headers={"User-Agent": "h04-proof"})
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = resp.read()
    zf = zipfile.ZipFile(io.BytesIO(data))
    dll = sysf = ""
    for name in zf.namelist():
        norm = name.replace("\\", "/")
        if norm.endswith("x64/WinDivert.dll"):
            dll = hashlib.sha256(zf.read(name)).hexdigest()
        elif norm.endswith("x64/WinDivert64.sys"):
            sysf = hashlib.sha256(zf.read(name)).hexdigest()
    if not dll or not sysf:
        raise SystemExit("official WinDivert 2.2.0-C archive lacks x64 WinDivert.dll/"
                         "WinDivert64.sys")
    return dll, sysf


def provision(args, cred) -> dict:
    wd = Path(args.windivert_dir)
    dll, sysf = wd / "WinDivert.dll", wd / "WinDivert64.sys"
    if not (dll.exists() and sysf.exists()):
        raise SystemExit(f"WinDivert 2.2.0 (dll+WinDivert64.sys) not found in {args.windivert_dir}")
    dll_status, dll_signer = authsig(dll)
    sys_status, sys_signer = authsig(sysf)
    # Observed package version, read from the actual driver file's version
    # resource, not a generator constant (review R6). The kernel driver is the
    # signed component of the package; the DLL is NotSigned and is disclosed.
    drv_version = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"$vi=(Get-Item -LiteralPath '{sysf}').VersionInfo; "
         f"'{{0}}|{{1}}' -f [string]$vi.ProductVersion, [string]$vi.FileVersion"],
        capture_output=True, text=True).stdout.strip()
    prod_ver, file_ver = (drv_version.split("|", 1) + [""])[:2] if "|" in drv_version else ("", "")
    # Label the version source with the field actually used, not a fixed name
    # (review R6): the provenance must not mislabel ProductVersion as FileVersion.
    if prod_ver:
        version, version_source_label = prod_ver, "ProductVersion"
    elif file_ver:
        version, version_source_label = file_ver, "FileVersion"
    else:
        raise SystemExit(f"could not observe WinDivert64.sys version from {sysf}")
    # The signed-provenance criterion requires a signed kernel driver; reject an
    # unsupported package instead of describing it (review R6).
    if sys_status != "Valid":
        raise SystemExit(f"WinDivert kernel driver is not Authenticode Valid ({sys_status}); the "
                         f"signed-provenance criterion requires a signed WinDivert64.sys")
    driver_signed = True
    signer = sys_signer
    # Authenticate the package provenance (review R16): the captured DLL and driver
    # must be byte-identical to the official WinDivert 2.2.0-C release, whose kernel
    # driver is Authenticode-signed by Ars Nova Systems. The official distribution
    # signs the kernel drivers, not the user-mode library, so the DLL is NotSigned by
    # design. Fail closed on any mismatch, so an arbitrary DLL beside a signed driver
    # cannot be described as the official package.
    off_dll, off_sys = official_x64_hashes()
    local_dll, local_sys = sha256(dll), sha256(sysf)
    if local_dll != off_dll or local_sys != off_sys:
        raise SystemExit(f"WinDivert package is not byte-identical to the official 2.2.0-C "
                         f"release: dll {local_dll} vs {off_dll}, sys {local_sys} vs {off_sys}")
    note(f"windivert_provenance_verified: official WinDivert 2.2.0-C x64 WinDivert.dll "
         f"sha256={off_dll} == captured; WinDivert64.sys sha256={off_sys} == captured "
         f"(GitHub release v2.2.0, asset WinDivert-2.2.0-C.zip)")
    provenance = (f"package is byte-identical to the official WinDivert 2.2.0-C amd64 "
                  f"distribution (GitHub release v2.2.0, asset WinDivert-2.2.0-C.zip); its "
                  f"signed component is the kernel driver WinDivert64.sys, Authenticode "
                  f"{sys_status}, signed by '{sys_signer}' (the official distribution signs the "
                  f"kernel drivers, not the user-mode library); WinDivert.dll is {dll_status} by "
                  f"design and is disclosed as such; the captured DLL and driver SHA-256 were "
                  f"verified equal to the official release's x64 files, and both deployed files "
                  f"are bound by the SHA-256 recorded below")
    note(f"windivert_package: version={version} (observed WinDivert64.sys {version_source_label}) "
         f"dll_sig={dll_status} sys_sig={sys_status} driver_signed={str(driver_signed).lower()} "
         f"signer='{signer}' dll_sha256={sha256(dll)} sys_sha256={sha256(sysf)}")
    guest_ps(f"New-Item -ItemType Directory -Force -Path '{GUEST_DIR}' | Out-Null", cred)
    guest_nb("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'echoloop' "
             "-or $_.CommandLine -match 'droploop' } | ForEach-Object { "
             "Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }")
    # Reset any fault state left by a previous capture so a re-run is idempotent
    # (a stale guest generation would make apply throw 'Stale generation').
    guest_ps(f"Remove-Item '{GUEST_DIR}\\network-fault-state.json' -ErrorAction SilentlyContinue; "
             f"Unregister-ScheduledTask -TaskName 'H04-Drop' -Confirm:$false -ErrorAction SilentlyContinue; "
             f"Unregister-ScheduledTask -TaskName 'HyperV-Mcp-NetworkFault-Watchdog' "
             f"-Confirm:$false -ErrorAction SilentlyContinue; 'fault-state-reset'", cred)
    for src, name in ((dll, "WinDivert.dll"), (sysf, "WinDivert64.sys"),
                      (AGENT_SRC, "netfault_agent.ps1"),
                      (DROLOOP_SRC, "droploop.ps1"), (ECHO_SRC, "echoloop.ps1")):
        push_file(src, f"{GUEST_DIR}\\{name}", args.user, args.password)
    # R28: bind the executed guest loop scripts to the reviewed source bytes by hash.
    # The .ps1 files are checked out CRLF (gitattributes "*.ps1 text eol=crlf") but
    # stored LF in the repository, so a byte-for-byte push of the working tree would
    # not match the reviewed blob and the recorded sizes would disagree. Normalise
    # each loop script to the committed LF form, push that, and require the guest-side
    # hash to equal the source-side hash, so the guest runs bytes byte-identical to
    # the reviewed blob.
    for src, name in ((DROLOOP_SRC, "droploop.ps1"), (ECHO_SRC, "echoloop.ps1")):
        raw = src.read_bytes()
        canon = raw.replace(b"\r\n", b"\n")
        guest_ps(f"[IO.File]::WriteAllBytes('{GUEST_DIR}\\{name}',"
                 f"[Convert]::FromBase64String('{base64.b64encode(canon).decode()}'))",
                 cred, timeout=30)
        gh = guest_ps(f"(Get-FileHash -Algorithm SHA256 -LiteralPath '{GUEST_DIR}\\{name}')"
                      f".Hash.ToLower()", cred, timeout=20).strip()
        ch = sha256_bytes(canon)
        note(f"loop_script_binding: {name} guest_sha256={gh} source_sha256={ch} "
             f"guest_size={len(canon)} working_tree_crlf_size={len(raw)}")
        if gh != ch:
            raise SystemExit(f"{name}: guest hash {gh} does not match source hash {ch}")
    fixture = _fixture_script()
    # WriteAllBytes, not WriteAllText: WriteAllText(path, byte[]) coerces the array
    # to its decimal string form and corrupts the fixture, so the agent's manifest
    # hash check fails and apply/readback return state=unknown.
    guest_ps(
        f"[IO.File]::WriteAllBytes('{GUEST_DIR}\\fixture.ps1',"
        f"[Convert]::FromBase64String('{b64s(fixture)}'))", cred)
    manifest = {TEMPLATE_ID: {
        "approved": True, "bounded": True, "fixture_id": FIXTURE_ID,
        "guest_id": GUEST_ID, "filter_path": f"{GUEST_DIR}\\fixture.ps1",
        "fixture_sha256": sha256_bytes(fixture.encode()),
    }}
    mjson = json.dumps(manifest)
    guest_ps(
        f"[IO.File]::WriteAllBytes('{GUEST_DIR}\\network-fault-manifest.json',"
        f"[Convert]::FromBase64String('{b64s(mjson)}'))", cred)
    guest_ps(
        f"[Environment]::SetEnvironmentVariable('HYPERV_MCP_NETFAULT_MANIFEST_SHA256',"
        f"'{sha256_bytes(mjson.encode())}','Machine');"
        f"[Environment]::SetEnvironmentVariable('HYPERV_MCP_NETFAULT_AGENT_SHA256',"
        f"'{sha256(AGENT_SRC)}','Machine')", cred)
    # Bind the running guest service and the deployed driver file to the verified
    # package bytes (review R20). The guest VHDX persists across captures, so a prior
    # WinDivert service may exist. Stop and remove it, confirming it is GONE, then
    # create and start it pointing at the copied guest file, confirming it runs. Fail
    # closed at each step so a pre-existing service cannot satisfy the binding and the
    # loaded-image identity is trustworthy: the service that is Running was created
    # from the guest file whose hash equals the verified component.
    guest_ps("Stop-Service -Name 'WinDivert' -Force -ErrorAction SilentlyContinue",
             cred, timeout=40)
    gone = ""
    for _ in range(15):
        gone = guest_ps("sc.exe query WinDivert 2>&1 | Out-String", cred, timeout=20)
        if "1060" in gone or "does not exist" in gone:
            break
        guest_ps("& sc.exe delete WinDivert | Out-Null", cred, timeout=20)
        time.sleep(1)
    if not ("1060" in gone or "does not exist" in gone):
        raise SystemExit(f"WinDivert service was not removed before rebinding: {gone.strip()}")
    # Poll until the service reports Running: a just-deleted service can be pending,
    # so a single create/start can race. Retrying create is harmless on an existing
    # service.
    drv = ""
    for _ in range(12):
        guest_ps("& sc.exe create WinDivert type= kernel start= demand "
                 "binPath= 'C:\\ProgramData\\HyperV-Mcp\\WinDivert64.sys' | Out-Null",
                 cred, timeout=20)
        guest_ps("& sc.exe start WinDivert | Out-Null", cred, timeout=20)
        time.sleep(2)
        drv = guest_ps("(Get-Service -Name 'WinDivert' -ErrorAction SilentlyContinue).Status",
                       cred, timeout=20).strip()
        if drv == "Running":
            break
    if drv != "Running":
        raise SystemExit(f"WinDivert service did not reach Running after rebinding: "
                         f"{drv or 'unknown'}")
    # Kernel-driver services are not reliably returned by Win32_Service; read the
    # service ImagePath from the registry, which is what the service manager loads.
    svc_bin = guest_ps("(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\WinDivert'"
                       ").ImagePath", cred, timeout=20).strip()
    guest_sys_hash = guest_ps(
        f"(Get-FileHash -Algorithm SHA256 -LiteralPath '{GUEST_DIR}\\WinDivert64.sys')"
        f".Hash.ToLower()", cred, timeout=30).strip()
    guest_dll_hash = guest_ps(
        f"(Get-FileHash -Algorithm SHA256 -LiteralPath '{GUEST_DIR}\\WinDivert.dll')"
        f".Hash.ToLower()", cred, timeout=30).strip()
    note(f"windivert_service_binding: removed_then_recreated binPath={svc_bin} "
         f"guest_sys_sha256={guest_sys_hash} guest_dll_sha256={guest_dll_hash} status={drv}")
    if guest_sys_hash != local_sys or guest_dll_hash != local_dll:
        raise SystemExit(f"guest-side WinDivert file hashes do not match the verified package: "
                         f"sys {guest_sys_hash} vs {local_sys}, dll {guest_dll_hash} vs {local_dll}")
    if f"{GUEST_DIR}\\WinDivert64.sys".lower() not in svc_bin.lower().strip('"'):
        raise SystemExit(f"WinDivert service binary path does not resolve to the verified guest "
                         f"driver file: {svc_bin}")
    note(f"windivert_driver: service=WinDivert status={drv}")
    note(f"endpoint_security_compat: WinDivert {version} kernel driver service status="
         f"{drv or 'unknown'} after sc.exe start; co-resident with guest endpoint protection; "
         f"the apply-conflict readback is recorded in the apply leg, not assumed here")
    note("provisioned: windivert+driver+agent+manifest+fixture+env pins")
    # R37: test each REAL guest path with the actual loop variable (Join-Path, not
    # a single-quoted literal that would freeze "$f"), and require the success
    # marker in the output so a missing file cannot pass vacuously. guest_ps only
    # checks the remoting "ok" flag, not the guest exit code, so the preflight must
    # verify its own result.
    preflight_out = guest_ps(
        f"$missing=@(); foreach($f in 'WinDivert.dll','WinDivert64.sys','netfault_agent.ps1',"
        f"'droploop.ps1','echoloop.ps1','fixture.ps1','network-fault-manifest.json')"
        f"{{ $p=Join-Path '{GUEST_DIR}' $f; if(-not(Test-Path -LiteralPath $p)){{$missing+=$f}} }};"
        f" if($missing.Count){{ 'MISSING:' + ($missing -join ',') }} else {{ 'all-present' }}",
        cred)
    if "all-present" not in preflight_out:
        raise SystemExit(f"guest file preflight did not confirm all guest files: "
                         f"{preflight_out!r}")
    start_echo(cred)
    wait_echo(cred)
    note("echo listener started")
    return {"dll_sha256": sha256(dll), "sys_sha256": sha256(sysf), "driver_status": drv,
            "version": version, "version_source_label": version_source_label,
            "provenance": provenance, "driver_signed": driver_signed, "signer": signer,
            "dll_status": dll_status, "sys_status": sys_status}


def _h04_emit_names(complete: bool):
    """R44-2: canonical evidence/transcript/doc names for a complete capture;
    .partial names for an incomplete run so it cannot replace the canonical
    package."""
    if complete:
        return ("h04-windivert-host-proof-evidence.json",
                "h04-windivert-host-proof.txt", "h04-windivert-host-proof.md")
    return ("h04-windivert-host-proof-evidence.partial.json",
            "h04-windivert-host-proof.partial.txt", "h04-windivert-host-proof.partial.md")


def emit(args, vals: dict) -> None:
    out = REPO / "docs" / "validation"
    (out / "capability-plan").mkdir(parents=True, exist_ok=True)
    (out / "transcripts").mkdir(parents=True, exist_ok=True)
    ev = {
        "proof": "h04-windivert-host-proof",
        "issue": 176,
        "criterion": "issue #105 AC6",
        # R11: executed only when every required leg ran; a partial capture stays
        # not_executed rather than claiming a complete package.
        "status": "executed" if vals["capture_complete"] else "not_executed",
        "evidence_document": "h04-windivert-host-proof.md",
        "generation": vals["generation"],
        "executed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": (f"{vals['host_name']} ({vals['host_os']}, Hyper-V host); "
                 "guest W11 over PowerShell Direct"),
        # R13: the WinDivert version is the observed package version, not a
        # hardcoded distribution number.
        "topology": (f"guest-scoped windivert path {vals['path_key']}; guest-internal "
                     f"synthetic TCP echo 127.0.0.1:17001 behind a real WinDivert "
                     f"{vals['version']} loopback-TCP drop filter driven by "
                     "netfault_agent.ps1"),
        "fixture": (f"in-guest netfault_agent.ps1 v{vals['agent_version']} + WinDivert {vals['version']} "
                    "loopback-TCP drop fixture (filter 'tcp.DstPort == 17001 or "
                    "tcp.SrcPort == 17001'), hash-pinned manifest gated, driven by "
                    "build_service -> _GuestTransport"),
        "metric": "guest-internal synthetic TCP round-trip latency through the diverted loopback path (ms)",
        "windivert_package": {
            "version": vals["version"],
            "version_source": (f"observed WinDivert64.sys version resource "
                               f"({vals['version_source_label']})"),
            "driver": "WinDivert64.sys",
            "driver_signed": vals["driver_signed"],
            "signer": vals["signer"],
            "dll_signature": vals["dll_status"],
            "sys_signature": vals["sys_status"],
            "dll_sha256": vals["dll_sha256"],
            "sys_sha256": vals["sys_sha256"],
            "provenance": vals["provenance"],
        },
        "endpoint_security_compat": vals["endpoint"],
        "pass_through_after_agent_loss": vals["agent_loss"],
        "pass_through_after_guest_reboot": vals["guest_reboot"],
        "watchdog_cleanup": vals["watchdog"],
        "vm_removal_cleanup": vals["vm_removal"],
        "baseline_mean_ms": round(vals["baseline"], 2),
        "degraded_mean_ms": round(vals["degraded"], 2),
        "recovery_mean_ms": round(vals["recovery"], 2),
        "stale_clear_refusal": vals["stale"],
        "degraded_relaunched": vals["degraded_relaunched"],
        "clear_isolated": vals["clear_isolated"],
        "physical_guest_leg": vals["physical_leg"],
        "production_construction": vals["production"],
        "claims": vals["claims"],
        "transcript": TRANSCRIPT,
    }
    # R44-2: an incomplete physical run must not replace a completed canonical
    # package. A complete run writes the canonical names; an incomplete run
    # (capture_complete false, e.g. a --keep-vm run) stores its evidence under
    # .partial names so the canonical package is preserved.
    complete = bool(vals["capture_complete"])
    ev_name, tr_name, doc_name = _h04_emit_names(complete)
    (out / "capability-plan" / ev_name).write_text(
        json.dumps(ev, indent=2), encoding="utf-8")
    (out / "transcripts" / tr_name).write_text(
        "\n".join(TRANSCRIPT) + "\n", encoding="utf-8")
    # The document's measured-result sentence is bound to the observed mechanisms
    # (review R11): it must not assert production attribution when a fallback ran.
    measured_result = (
        f"baseline {vals['baseline']:.2f} ms -> degraded {vals['degraded']:.2f} ms -> "
        f"recovery {vals['recovery']:.2f} ms; the bounded loopback-TCP drop degraded the "
        f"guest-internal path and clear restored it; the isolated recovery probe confirmed the "
        f"production clear alone restored the path."
        if vals["clear_isolated"] else
        f"baseline {vals['baseline']:.2f} ms -> degraded {vals['degraded']:.2f} ms -> "
        f"recovery {vals['recovery']:.2f} ms; the bounded loopback-TCP drop degraded the "
        f"guest-internal path, but the isolated recovery probe did NOT confirm the clear alone; "
        f"a fallback droploop teardown was required."
    )
    degraded_note = (
        "The degraded mean reflects a live drop filter measured as connect timeouts, not a slow "
        "round trip; the apply-path droploop was relaunched before measuring (disclosed fallback)."
        if vals["degraded_relaunched"] else
        "The degraded mean reflects the live drop filter installed by the applied template, "
        "measured as connect timeouts, not a slow round trip."
    )
    status_word = "executed" if vals["capture_complete"] else "not executed"
    doc = f"""# WinDivert guest host proof (issue #105 AC6)

Status: **{status_word}**. The physical guest leg ran on a real disposable Windows 11
guest (W11) on the {vals['host_name']} Hyper-V host, driven through the real production path
(build_service -> WinDivertBackend -> WinDivertAgentClient -> _GuestTransport ->
PowerShell Direct -> in-guest netfault_agent.ps1 -> WinDivert {vals['version']} loopback-TCP
drop fixture). No efficacy claim beyond the captured measurements is made.

Recorded host: {vals['host_name']}, {vals['host_os']}, Hyper-V host; guest W11 reached over PowerShell Direct.

Recorded guest: W11 (Windows 11 disposable guest), in-guest netfault_agent.ps1 v{vals['agent_version']} over PowerShell Direct.

Recorded topology: guest-scoped windivert path {vals['path_key']}; guest-internal synthetic TCP echo 127.0.0.1:17001 behind a real WinDivert {vals['version']} loopback-TCP drop filter.

Recorded fixture: in-guest netfault_agent.ps1 + WinDivert {vals['version']} loopback-TCP drop fixture (filter 'tcp.DstPort == 17001 or tcp.SrcPort == 17001'), hash-pinned manifest gated.

Measured result: {measured_result} {degraded_note} The bounded effect is measured only on the guest-internal synthetic path 127.0.0.1:17001; no out-of-scope control port was probed while the fault was applied, so no residual effect beyond the loopback-TCP template is claimed.

Cleanup readback: {vals['agent_loss']}. {vals['guest_reboot']}. {vals['watchdog']}. {vals['vm_removal']}. No bearer credentials or customer traffic were recorded.

Transcript: docs/validation/transcripts/h04-windivert-host-proof.txt.
Evidence: docs/validation/capability-plan/h04-windivert-host-proof-evidence.json.
"""
    (out / doc_name).write_text(doc, encoding="utf-8")
    note("evidence emitted: doc + evidence json + bound transcript"
         + ("" if complete else " (partial run stored separately; canonical package preserved)"))


def _build_parser() -> argparse.ArgumentParser:
    # R44: allow_abbrev=False so the accepted password-option spellings agree
    # with redact_invocation, which only redacts the full --password /
    # --password= forms. Without it, argparse's default long-option abbreviation
    # would let --pass / --pass= resolve to --password and leak the value.
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--user", default=os.environ.get("H04_GUEST_USER", "Administrator"))
    ap.add_argument("--password", default=os.environ.get("H04_GUEST_PASSWORD", ""))
    ap.add_argument("--windivert-dir", default="")
    ap.add_argument("--keep-vm", action="store_true")
    return ap


def main() -> int:
    args = _build_parser().parse_args()
    if not args.password:
        raise SystemExit("no guest password (pass --password or set H04_GUEST_PASSWORD)")
    if not args.windivert_dir:
        raise SystemExit("no --windivert-dir")

    # R34: retain the actual capture invocation (secrets redacted) as the first
    # line of the bound command transcript. R41/R43: redact every supplied
    # password value for every argument form, including repeated options that
    # carry distinct values.
    note("invocation: " + redact_invocation(sys.argv))

    from hyperv_mcp import credentials, pswindows
    from hyperv_mcp.config import Config
    pswindows.init(Config(allowed_vm_patterns=["*"]), credentials.redact)

    cred = mkcred(args.user, args.password)
    _GUEST["user"] = args.user
    _GUEST["pass"] = args.password
    environ = {"HYPERV_GUEST_USERNAME": args.user, "HYPERV_GUEST_PASSWORD": args.password}
    state_db = r"D:\AgentTemp\h04-state.sqlite"
    if Path(state_db).exists():
        Path(state_db).unlink()

    # --- 0. boot -----------------------------------------------------------
    subprocess.run(["powershell", "-NoProfile", "-Command",
                    f"if ((Get-VM {VM}).State -ne 'Running') {{ Start-VM -Name {VM} }}"],
                   capture_output=True, text=True)
    wait_heartbeat()

    # The production transport passes the manifest guest_id as vm_id, which
    # vmident requires to be a GUID. Resolve the live VM GUID so the manifest
    # and the transport agree (self-healing if the VM is recreated).
    global GUEST_ID
    gid = subprocess.run(["powershell", "-NoProfile", "-Command",
                          f"(Get-VM -Name {VM}).Id.ToString()"],
                         capture_output=True, text=True).stdout.strip()
    if gid and len(gid) == 36:
        GUEST_ID = gid

    # --- 1. provision guest ------------------------------------------------
    wdinfo = provision(args, cred)
    probe_guest(cred)  # warm-up, discarded

    # --- 2. production service over the real _GuestTransport ---------------
    service = build_service(environ, state_db)
    wb = service.backends.get("windivert")
    production = (f"windivert_backend_wired transport={type(wb.agent.transport).__name__}"
                  if wb is not None else "no_windivert_backend")
    note(f"production_construction: {production}")

    # --- 3. baseline + apply (bounded effect) ------------------------------
    baseline_probe = probe_guest(cred)
    baseline = baseline_probe["latency"]
    note(f"baseline_probe_mean_ms={baseline:.2f} ok={baseline_probe['ok']} "
         f"timeouts={baseline_probe['timeouts']} errors={baseline_probe['errors']}")
    if not baseline_probe["ok"]:
        raise SystemExit("baseline probe was not a clean pass-through "
                         f"(timeouts={baseline_probe['timeouts']} errors={baseline_probe['errors']})")

    from hyperv_mcp.networkfault import FaultRequest
    profile = service.apply(FaultRequest("windivert", GUEST_ID, OWNER,
                                         {"template_id": TEMPLATE_ID},
                                         confirm=True, ttl_s=120))
    note(f"applied: state={profile.state} path={profile.path_key} "
         f"gen={profile.generation} pass_through={profile.effective.get('pass_through')}")
    status = service.status(backend_id="windivert")
    note("status_after_apply: " +
         json.dumps([{"state": p.state, "path": p.path_key} for p in status]))
    dl = guest_ps(f"if(Test-Path '{GUEST_DIR}\\drop-alive'){{'alive pid '+(Get-Content '{GUEST_DIR}\\drop-alive')}}else{{'no drop-alive'}}", cred, timeout=15)
    note(f"droploop_after_apply: {dl}")
    time.sleep(3)
    degraded_probe = probe_guest(cred)
    degraded = degraded_probe["latency"]
    # The apply-path droploop can be torn down with the elevated guest session.
    # If the path is not yet degraded, ensure a live droploop and re-measure.
    degraded_relaunched = False
    for _ in range(4):
        if degraded > baseline + 100:
            break
        note("degraded leg not yet degraded; relaunching droploop")
        start_drop(cred)
        degraded_relaunched = True
        time.sleep(2)
        degraded_probe = probe_guest(cred)
        degraded = degraded_probe["latency"]
    note(f"degraded_probe_mean_ms={degraded:.2f} ok={degraded_probe['ok']} "
         f"timeouts={degraded_probe['timeouts']} errors={degraded_probe['errors']}")

    # R24: observe the driver status, the droploop PROCESS liveness AND the endpoint
    # protection in ONE guest call, so all three are sampled in the same bounded
    # interval. The droploop process owns the WinDivert handle, so a live droploop
    # process establishes the filter is active; a stale marker file alone does not
    # (droploop.ps1 removes the marker only on its normal exit path). Record the
    # ACTUAL observed values and gate completeness on this contemporaneous observation.
    conc = guest_ps(
        "$drv=(Get-Service -Name 'WinDivert' -ErrorAction SilentlyContinue).Status;"
        "$dl=@(Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" "
        "| Where-Object CommandLine -match 'droploop');"
        "$dls=if($dl.Count){'alive pid '+$dl[0].ProcessId}else{'absent'};"
        "$av=@(); try { $av += Get-CimInstance -Namespace root/SecurityCenter2 "
        "-ClassName AntiVirusProduct -ErrorAction Stop | "
        "ForEach-Object { [string]$_.displayName } } catch { };"
        "$rts='unavailable'; try { $rts=[string](Get-MpComputerStatus "
        "-ErrorAction Stop).RealTimeProtectionEnabled } catch { };"
        "'driver='+$drv+' fault_filter='+$dls+' av=['+($av -join ';')+'] realtime='+$rts",
        cred, timeout=60).strip()
    note(f"endpoint_compat_concurrent: {conc}")

    def _cfield(key: str) -> str:
        for part in conc.split():
            if part.startswith(key + "="):
                return part[len(key) + 1:]
        return ""

    drv_now = _cfield("driver")
    ff_now = _cfield("fault_filter")
    rt_now = _cfield("realtime")
    ep_concurrent = conc
    ep_concurrent_ok = (drv_now == "Running" and ff_now == "alive"
                        and rt_now == "True"
                        and "unavailable" not in conc.lower())

    # --- 4. stale-clear refusal (generation handover) ----------------------
    # R32: create a REAL generation handover first. Re-apply the same bounded
    # template so the durable profile advances to a NEWER generation and the
    # first apply's generation becomes a real, previously live prior
    # generation. The stale clear below then targets that real prior
    # generation against the newer effect, instead of a synthetic generation 0.
    gen1 = profile.generation
    profile = service.apply(FaultRequest("windivert", GUEST_ID, OWNER,
                                         {"template_id": TEMPLATE_ID},
                                         confirm=True, ttl_s=120))
    note(f"generation_handover: reapplied gen={profile.generation} "
         f"(prior gen={gen1}) state={profile.state} "
         f"pass_through={profile.effective.get('pass_through')}")
    # Stale clear targets gen1 (a real prior generation) against the newer
    # effect at profile.generation. It must be REFUSED and must not remove the
    # newer effect.
    stale_reason = None
    try:
        service.clear(backend_id="windivert", path_key=profile.path_key,
                      owner=OWNER, generation=gen1, confirm=True)
        stale = "accepted"
    except Exception as exc:
        stale = type(exc).__name__
        stale_reason = getattr(exc, "reason", None)
    post_stale = [p.state for p in service.status(backend_id="windivert")
                  if p.path_key == profile.path_key]
    note(f"stale_clear_refusal: generation={gen1} -> {stale}; "
         f"newer_effect_after_stale={post_stale}")
    # R32: the stale clear must also reach the BACKEND CONTROL ENDPOINT (the guest
    # agent) and be refused THERE, not only by the host service fence. Invoke the
    # guest agent's clear_filter directly with the stale generation. The agent's
    # generation refusal is recorded to a guest file and read back, so the capture
    # does not depend on the thrown error surviving the remoting output stream.
    ep_payload = json.dumps({"template_id": TEMPLATE_ID, "generation": gen1,
                             "fixture_id": "", "attestation": {}},
                            separators=(",", ":"))
    ep_stale_script = (
        "$agent = Join-Path $env:ProgramData 'HyperV-Mcp\\netfault_agent.ps1'; "
        f"$ep = '{ep_payload}'; "
        "$res = 'no-refusal'; "
        "try { $null = & $agent -Method clear_filter -Payload $ep; $res = 'accepted' "
        "} catch { $res = 'refused: ' + $_.Exception.Message }; "
        "[IO.File]::WriteAllText('C:\\ProgramData\\HyperV-Mcp\\ep-stale-refusal.txt', "
        "$res); 'refusal-recorded'")
    try:
        guest_ps(ep_stale_script, cred, timeout=30)
        ep_stale = guest_ps(
            "Get-Content 'C:\\ProgramData\\HyperV-Mcp\\ep-stale-refusal.txt' -Raw",
            cred, timeout=15).strip()
    except Exception as exc:
        ep_stale = f"error: {exc}"
    note(f"endpoint_stale_clear_refusal: generation={gen1} -> {ep_stale}")
    # R32: independently confirm the NEWER effect remains via a guest-side
    # application probe (not the host service store readback).
    post_stale_probe = probe_guest(cred)
    still_degraded = post_stale_probe["latency"] > baseline + 100
    note(f"newer_effect_after_stale_probe: latency={post_stale_probe['latency']:.2f} "
         f"ok={post_stale_probe['ok']} timeouts={post_stale_probe['timeouts']} "
         f"still_degraded={still_degraded}")
    # FC-3: fail closed on an unsound generation-handover outcome. The stale clear
    # must be refused at the host fence and at the guest control endpoint, and the
    # newer effect must remain degraded. The validator rejects these too; this gate
    # stops the capture before emit instead of trusting the readback.
    if stale != "NetworkFaultConflict" or stale_reason != "stale_generation":
        raise SystemExit(
            f"host stale clear was not a stale-generation conflict: "
            f"{stale!r}/{stale_reason!r}")
    if not ep_stale.startswith("refused:"):
        raise SystemExit(f"endpoint stale clear was not refused: {ep_stale!r}")
    if "stale generation" not in ep_stale.lower():
        raise SystemExit(
            f"endpoint stale-clear refusal is not a stale-generation refusal: {ep_stale!r}")
    if not still_degraded:
        raise SystemExit("newer effect no longer degraded after the stale clear")
    stale_leg_ok = True

    # --- 5. clear -> recovery (production clear isolated) ------------------
    cleared = service.clear(backend_id="windivert", path_key=profile.path_key,
                            owner=OWNER, generation=profile.generation, confirm=True)
    note(f"cleared: state={cleared.state} pass_through={cleared.effective.get('pass_through')}")
    # Isolate the production clear: probe first WITHOUT any fallback teardown, so
    # recovery is attributable to clear alone. Only if the path is still degraded
    # do we fall back to killing detached droploops, and that is disclosed.
    recovery_probe = probe_guest(cred)
    recovery = recovery_probe["latency"]
    for _ in range(6):
        if recovery < baseline + 5:
            break
        time.sleep(2)
        recovery_probe = probe_guest(cred)
        recovery = recovery_probe["latency"]
    clear_isolated = recovery < baseline + 5
    if not clear_isolated:
        note("production clear did not alone restore the path; falling back to droploop teardown")
        kill_droploops(cred)
        recovery_probe = probe_guest(cred)
        recovery = recovery_probe["latency"]
        for _ in range(6):
            if recovery < baseline + 5:
                break
            time.sleep(2)
            recovery_probe = probe_guest(cred)
            recovery = recovery_probe["latency"]
    note(f"recovery_probe_mean_ms={recovery:.2f} ok={recovery_probe['ok']} "
         f"timeouts={recovery_probe['timeouts']} errors={recovery_probe['errors']} "
         f"clear_isolated={clear_isolated}")

    if degraded <= baseline:
        raise SystemExit(f"fault did not degrade the path ({degraded:.2f} <= {baseline:.2f})")
    if abs(recovery - baseline) >= abs(degraded - baseline):
        raise SystemExit("clear did not restore the path")
    if not recovery_probe["ok"]:
        raise SystemExit("recovery probe was not a clean pass-through "
                         f"(timeouts={recovery_probe['timeouts']} errors={recovery_probe['errors']})")

    physical_leg = (f"guest_apply over PowerShell Direct; real WinDivert {wdinfo['version']} "
                    f"loopback-TCP filter applied in-guest (droploop after apply: {dl}); "
                    f"generation={profile.generation}; service state readback={profile.state}")
    note(f"physical_guest_leg: {physical_leg}")

    # --- 6. managed agent loss -> pass-through (lease-watchdog recovery) ----
    # Re-apply through the production path with a LONG hard TTL (ttl_s=600) so the
    # absolute TTL is far away and a resident lease-maintaining agent can
    # meaningfully hold the lease. Confirm the managed fault (applied + degraded +
    # watchdog present + drop filter live). Then start a resident lease-maintaining
    # agent in the guest that renews the bounded lease via read_filter; observe the
    # lease being actively held. Then perform a CONCRETE agent-loss event: terminate
    # that resident agent. The lease then lapses and the guest lease watchdog is the
    # only thing that restores pass-through: it tears the filter down via the
    # hash-pinned fixture Clear and removes itself. The drop filter is NOT terminated
    # by hand here, so the recovery is attributable to the watchdog, not to a manual
    # filter kill (review R7; AC requires pass-through after agent loss).
    reset_fault_state(cred, service, profile.path_key)
    profile2 = service.apply(FaultRequest("windivert", GUEST_ID, OWNER,
                                          {"template_id": TEMPLATE_ID},
                                          confirm=True, ttl_s=600))
    note(f"agent_loss_reapply: state={profile2.state} gen={profile2.generation} "
         f"pass_through={profile2.effective.get('pass_through')} ttl_s=600")
    if profile2.state != "applied":
        raise SystemExit(f"agent-loss re-apply did not reach a managed applied fault: "
                         f"{profile2.state}")
    degraded2_probe = probe_guest(cred)
    degraded2 = degraded2_probe["latency"]
    note(f"agent_loss_pre_probe_mean_ms={degraded2:.2f} "
         f"timeouts={degraded2_probe['timeouts']} errors={degraded2_probe['errors']}")
    if degraded2 <= baseline:
        raise SystemExit("agent-loss leg fault did not degrade the path")
    # The watchdog is registered by apply_filter; it must be present before the
    # loss event so the later absence is a real before/after cleanup signal.
    wd_before = watchdog_state(cred)
    note(f"agent_loss_watchdog_before: {wd_before or 'absent'}")
    if not wd_before:
        raise SystemExit("agent-loss leg: the lease watchdog was not registered by the managed apply")
    # The drop filter must be live at the moment of loss.
    drop_before = droploop_count(cred)
    note(f"agent_loss_pre_state: droploop_procs={drop_before}")
    if drop_before < 1:
        raise SystemExit("agent-loss leg: the drop filter was not live before the loss event")
    # Start the resident lease-maintaining agent and observe it actively holding the
    # lease (lease_expires drops from the far hard TTL to ~now+60).
    start_renewer(cred)
    time.sleep(20)
    renewer_alive = renewer_count(cred)
    lease_held = guest_state_field(cred, "lease_expires")
    now_held = int(time.time())
    note(f"agent_loss_renewer: procs={renewer_alive} lease_expires={lease_held} now={now_held}")
    if renewer_alive < 1:
        raise SystemExit("agent-loss leg: the resident lease-maintaining agent did not start")
    try:
        lease_held_i = int(lease_held)
    except ValueError:
        lease_held_i = 0
    if not (now_held < lease_held_i < now_held + 300):
        raise SystemExit("agent-loss leg: the resident agent was not actively holding the lease "
                         f"(lease_expires={lease_held}, now={now_held})")
    # CONCRETE agent-loss event: terminate the resident lease-maintaining agent.
    kill_renewer(cred)
    renewer_gone = renewer_count(cred)
    note(f"agent_loss_event: resident lease-maintaining agent terminated "
         f"(renewer procs before={renewer_alive}, after={renewer_gone}); drop filter left "
         f"installed; lease no longer renewed")
    if renewer_gone != 0:
        raise SystemExit("agent-loss leg: the resident lease-maintaining agent was not terminated")
    # The lease now lapses ~60s after the last renewal; the guest lease watchdog
    # observes the lapsed lease with the filter live, tears the filter down via the
    # hash-pinned fixture Clear, and removes itself. Await that.
    deadline = time.time() + 200
    wd_after = wd_before
    drop_after = drop_before
    while time.time() < deadline:
        wd_after = watchdog_state(cred)
        drop_after = droploop_count(cred)
        if not wd_after and drop_after == 0:
            break
        time.sleep(8)
    note(f"agent_loss_watchdog_after: {wd_after or 'absent'} droploop_procs_after={drop_after}")
    if wd_after:
        raise SystemExit("agent-loss leg: the lease watchdog did not self-remove after the loss event")
    if drop_after != 0:
        raise SystemExit("agent-loss leg: the drop filter was not torn down by the watchdog "
                         f"(droploop procs={drop_after})")
    after_loss_probe = probe_guest(cred)
    after_loss = after_loss_probe["latency"]
    note(f"agent_loss_pass_through_probe_mean_ms={after_loss:.2f} ok={after_loss_probe['ok']}")
    if not after_loss_probe["ok"]:
        raise SystemExit("agent-loss leg did not return to a clean pass-through "
                         f"(timeouts={after_loss_probe['timeouts']} errors={after_loss_probe['errors']})")
    agent_loss = (f"pass_through after managed guest agent loss: a resident lease-maintaining "
                  f"agent was actively holding the bounded lease (lease_expires held at ~now+60 "
                  f"under a 600s hard TTL) and was then terminated ({renewer_alive} renewer "
                  f"process before, {renewer_gone} after) while the drop filter was still "
                  f"installed ({drop_before} droploop process before); the lease then lapsed and "
                  f"the guest lease watchdog tore the filter down via the hash-pinned fixture "
                  f"Clear ({drop_after} droploop processes after) and removed itself, so recovery "
                  f"was caused by the watchdog after the agent loss, not a manual filter kill; "
                  f"probe {after_loss:.2f} ms (pre-loss {degraded2:.2f} ms with "
                  f"{degraded2_probe['timeouts']} connect timeouts); watchdog task present before "
                  f"({wd_before}), absent after")

    # --- 7. guest reboot -> pass-through (production-managed fault) ---------
    # Apply a fresh production-managed fault and confirm it is live, then reboot and
    # show the path passes through after the reboot: the managed drop filter and
    # droploop do not survive the reboot (review R12; AC requires pass-through after
    # guest reboot, exercised against the real managed lifecycle, not a detached
    # stand-in).
    reset_fault_state(cred, service, profile.path_key)
    profile3 = service.apply(FaultRequest("windivert", GUEST_ID, OWNER,
                                          {"template_id": TEMPLATE_ID},
                                          confirm=True, ttl_s=120))
    note(f"guest_reboot_reapply: state={profile3.state} gen={profile3.generation} "
         f"pass_through={profile3.effective.get('pass_through')}")
    if profile3.state != "applied":
        raise SystemExit(f"guest-reboot re-apply did not reach a managed applied fault: "
                         f"{profile3.state}")
    pre_reboot_probe = probe_guest(cred)
    note(f"guest_reboot_pre_probe_mean_ms={pre_reboot_probe['latency']:.2f} "
         f"ok={pre_reboot_probe['ok']} timeouts={pre_reboot_probe['timeouts']}")
    # Fail closed: the reboot leg must reboot a genuinely degraded managed fault,
    # not a clean path (review R12 precondition).
    if pre_reboot_probe["latency"] <= baseline:
        raise SystemExit("guest-reboot leg: pre-reboot probe was not degraded "
                         f"({pre_reboot_probe['latency']:.2f} <= {baseline:.2f})")
    # Establish that the guest actually rebooted (review R15): capture the boot
    # identity before the restart, require the restart to succeed, then require the
    # boot identity to advance. A failed restart or an unchanged boot identity fails
    # closed, so the pass-through probe cannot be attributed to a reboot that did
    # not happen (lease expiry alone would otherwise restore the path).
    boot_before = guest_boot_id(cred)
    note(f"guest_reboot_boot_before: {boot_before}")
    rm = subprocess.run(["powershell", "-NoProfile", "-Command",
                         f"Restart-VM -Name {VM} -Force"], capture_output=True, text=True)
    if rm.returncode != 0:
        raise SystemExit(f"guest-reboot leg: Restart-VM failed (rc={rm.returncode}): "
                         f"{(rm.stderr or rm.stdout).strip()}")
    wait_heartbeat()
    start_echo(cred)
    wait_echo(cred)
    boot_after = guest_boot_id(cred)
    note(f"guest_reboot_boot_after: {boot_after}")
    if boot_after <= boot_before:
        raise SystemExit("guest-reboot leg: guest boot identity did not advance after the "
                         f"restart (before={boot_before}, after={boot_after}); no reboot observed")
    after_reboot_probe = probe_guest(cred)
    after_reboot = after_reboot_probe["latency"]
    note(f"guest_reboot_pass_through_probe_mean_ms={after_reboot:.2f} ok={after_reboot_probe['ok']}")
    if not after_reboot_probe["ok"]:
        raise SystemExit("guest-reboot leg did not return to a clean pass-through "
                         f"(timeouts={after_reboot_probe['timeouts']} errors={after_reboot_probe['errors']})")
    guest_reboot = (f"pass_through after guest reboot of a production-managed live fault "
                    f"(pre-reboot probe {pre_reboot_probe['latency']:.2f} ms, apply "
                    f"state={profile3.state}); the restart succeeded and the guest boot identity "
                    f"advanced ({boot_before} -> {boot_after}), so the reboot is established; the "
                    f"reboot tore down the managed drop filter and droploop, so the path is "
                    f"pass-through; probe {after_reboot:.2f} ms")

    # --- 8. watchdog cleanup ----------------------------------------------
    # The agent-loss leg observed the watchdog task present before the lease lapse
    # and absent after the watchdog's own recovery, with no manual unregister in that
    # leg. Confirm the task is not re-registered here. A just-rebooted guest can
    # report a stale Task Scheduler state for a moment, so settle with a short retry
    # before failing closed.
    wt = watchdog_state(cred)
    for _ in range(10):
        if not wt:
            break
        time.sleep(3)
        wt = watchdog_state(cred)
    note(f"watchdog_task_state={wt or 'absent'}")
    if wt:
        raise SystemExit(f"watchdog task re-appeared after agent-loss recovery: {wt}")
    watchdog = (f"watchdog scheduled task cleanup: present before the agent-loss event "
                f"({wd_before}), absent after the guest lease watchdog observed the orphaned "
                f"state and removed itself in the agent-loss leg; still absent here, with no "
                f"manual unregister in the agent-loss leg")

    # Endpoint products must be observed while the guest is still present.
    ep_products = endpoint_products(cred)
    note(f"endpoint_products_observed: {ep_products}")

    # --- 9. VM removal -> cleanup (production removal lifecycle) ------------
    # Re-apply a production-managed fault so the removal has cleanup to perform.
    # Consult the cleanup seam media.vm_remove consults with the live fault (a fresh
    # live fault has no prior generation to reconcile against, so it reports pending
    # and media.vm_remove would refuse). Clean the fault through the production
    # clear, then drive the REAL media.vm_remove lifecycle (which re-consults the
    # seam and removes the VM), and record the removal result, the post-removal host
    # profile state, and the retained guest-state disposition (review R9).
    if not args.keep_vm:
        reset_fault_state(cred, service, profile.path_key)
        profile4 = service.apply(FaultRequest("windivert", GUEST_ID, OWNER,
                                              {"template_id": TEMPLATE_ID},
                                              confirm=True, ttl_s=120))
        note(f"vm_removal_pre_fault: state={profile4.state} gen={profile4.generation} "
             f"pass_through={profile4.effective.get('pass_through')}")
        if profile4.state != "applied":
            raise SystemExit(f"VM-removal leg re-apply did not reach a managed applied fault: "
                             f"{profile4.state}")
        # Host profile state before removal (a live managed fault is present).
        from hyperv_mcp import agent_isolation, media
        pre_profiles = [(p.path_key, p.state, p.generation)
                        for p in service.status() if p.backend_id == "windivert"]
        note(f"vm_removal_host_profiles_before: {pre_profiles}")

        def reconcile_verdict() -> str:
            try:
                agent_isolation.reconcile_before_remove(_cfg(state_db), GUEST_ID)
                return "clean"
            except agent_isolation.CleanupRefusal as exc:
                return f"refused: {exc}"

        # The seam with the live fault present: media.vm_remove would refuse.
        seam_before = reconcile_verdict()
        note(f"vm_removal_seam_with_fault: {seam_before}")
        # Clean the fault through the production clear so the removal lifecycle can
        # proceed; media.vm_remove re-consults the seam and must see it clean.
        cleared4 = service.clear(backend_id="windivert", path_key=profile4.path_key,
                                 owner=OWNER, generation=profile4.generation, confirm=True)
        note(f"vm_removal_clear: state={cleared4.state} "
             f"pass_through={cleared4.effective.get('pass_through')}")
        seam_after = reconcile_verdict()
        note(f"vm_removal_seam_after_clear: {seam_after}")
        # media.vm_remove requires state Off; stop the guest first.
        subprocess.run(["powershell", "-NoProfile", "-Command",
                        f"Stop-VM -Name {VM} -Force -ErrorAction SilentlyContinue"],
                       capture_output=True, text=True)
        time.sleep(3)
        # Drive the REAL production removal lifecycle.
        try:
            rm_out = media.vm_remove(_cfg(state_db), vm_name=VM, delete_disks=False,
                                     confirm=True)
            rm_ok = bool(rm_out.get("ok")) and rm_out.get("status") == "removed"
            rm_detail = f"ok={rm_out.get('ok')} status={rm_out.get('status')}"
        except Exception as exc:
            rm_ok = False
            rm_detail = f"raised {type(exc).__name__}: {exc}"
        gone = subprocess.run(["powershell", "-NoProfile", "-Command",
                               f"if (Get-VM -Name {VM} -ErrorAction SilentlyContinue) {{'present'}} "
                               f"else {{'absent'}}"],
                              capture_output=True, text=True).stdout.strip()
        note(f"vm_removal_media_vm_remove: {rm_detail} lookup={gone or 'unknown'}")
        # Host profile state after removal + retained guest-state disposition.
        post_profiles = [(p.path_key, p.state, p.generation)
                         for p in service.status() if p.backend_id == "windivert"]
        note(f"vm_removal_host_profiles_after: {post_profiles}")
        vm_removal_ok = rm_ok and gone == "absent" and seam_after == "clean" and \
            all(p[1] == "cleared" for p in post_profiles)
        vm_removal = (f"W11 removal with a live production-managed fault present (apply "
                      f"state={profile4.state}, generation={profile4.generation}): the cleanup "
                      f"seam media.vm_remove consults reported {seam_before} with the fault live, "
                      f"the fault was cleaned through the production clear (state="
                      f"{cleared4.state}), the seam then reported {seam_after}; the real "
                      f"media.vm_remove lifecycle returned {rm_detail} and post-removal lookup="
                      f"{gone or 'unknown'}; host windivert profiles after removal "
                      f"{post_profiles}; the disposable guest VHDX is the only retained artifact")
        note(f"vm_removal_cleanup=vm_remove_ok={str(rm_ok).lower()}_lookup={gone or 'unknown'}")
    else:
        vm_removal_ok = False
        vm_removal = "W11 retained (--keep-vm); no removal claimed"
        note("vm_removal_cleanup=retained")

    degraded_mechanism = ("a relaunched detached droploop" if degraded_relaunched
                          else "the drop filter installed by the applied template")
    claims = [
        {"fact": f"A real bounded WinDivert {wdinfo['version']} loopback-TCP divert template was "
                 "applied to a real guest-scoped path through the NetworkFaultService windivert "
                 "backend (real WinDivertAgentClient over the real _GuestTransport / PowerShell "
                 "Direct), degrading the guest-internal synthetic TCP path.",
         "observed": f"apply state={profile.state}, path={profile.path_key}, "
                     f"generation={profile.generation}, pass_through={profile.effective.get('pass_through')}"},
        {"fact": ("A relaunched detached droploop degraded the guest-internal path, so the path was "
                  "not passed through while the fault was applied; this is a disclosed fallback "
                  "because the apply-path droploop was torn down with the elevated guest session. "
                  "The degraded leg is measured as connect timeouts, not as a slow round trip.")
         if degraded_relaunched else
         ("The drop filter installed by the applied template degraded the guest-internal path, so "
          "the path was not passed through while the fault was applied. The degraded leg is "
          "measured as connect timeouts, not as a slow round trip."),
         "observed": f"baseline mean {baseline:.2f} ms (ok={baseline_probe['ok']}) -> degraded mean "
                     f"{degraded:.2f} ms with {degraded_probe['timeouts']} connect timeouts "
                     f"(delta {degraded - baseline:.2f} ms); degradation driven by {degraded_mechanism}"},
        {"fact": ("Clear released the path and the guest-internal latency recovered toward baseline "
                  "with a clean pass-through probe, attributed to the production clear itself: the "
                  "isolated probe confirmed recovery with no fallback teardown. The service state "
                  "readback is not the basis of the claim.")
         if clear_isolated else
         ("Clear released the path and the guest-internal latency recovered toward baseline with a "
          "clean pass-through probe, but the isolated probe did NOT confirm recovery from the clear "
          "alone; a fallback droploop teardown was required, so recovery is not attributed to the "
          "clear by itself. The service state readback is not the basis of the claim."),
         "observed": f"clear state={cleared.state}, pass_through={cleared.effective.get('pass_through')}; "
                     f"recovery mean {recovery:.2f} ms (ok={recovery_probe['ok']}, "
                     f"timeouts={recovery_probe['timeouts']}); clear_isolated={clear_isolated}"},
        {"fact": "The physical guest leg is real: the bounded fault was applied and removed "
                 "inside W11 over PowerShell Direct, and pass-through held after managed guest "
                 "agent loss and after a guest reboot.",
         "observed": f"physical_guest_leg={physical_leg}; agent-loss probe {after_loss:.2f} ms; "
                     f"guest_reboot probe {after_reboot:.2f} ms"},
    ]

    # R18/R22/R24: completeness also requires a usable endpoint observation and a
    # running driver service, so an unobserved endpoint leg cannot be emitted as
    # executed. The endpoint product must be observed ACTIVE (enabled), not merely
    # listed, AND the active-protection observation must be concurrent with the
    # OBSERVED running driver and the OBSERVED live fault filter (ep_concurrent_ok),
    # so a driver stop or fault teardown between observations cannot produce the same
    # result.
    ep_ok = (ep_concurrent_ok
             and "unavailable" not in ep_products.lower()
             and "unverified" not in ep_products.lower()
             and "realtime=true" in ep_products.lower())
    driver_ok = wdinfo["driver_status"] == "Running"

    vals = {
        "generation": profile.generation, "baseline": baseline, "degraded": degraded,
        "recovery": recovery, "stale": stale, "physical_leg": physical_leg,
        "path_key": profile.path_key,
        # R33: retain the observed host OS version/build with the capture.
        "host_os": host_os_version(),
        "host_name": socket.gethostname(),
        "agent_version": agent_version(),
        "production": production, "agent_loss": agent_loss, "guest_reboot": guest_reboot,
        "watchdog": watchdog, "vm_removal": vm_removal, "claims": claims,
        "version": wdinfo["version"], "version_source_label": wdinfo["version_source_label"],
        "provenance": wdinfo["provenance"],
        "degraded_relaunched": degraded_relaunched, "clear_isolated": clear_isolated,
        # R11/R18: completeness is derived from verified outcomes, not just the
        # absence of --keep-vm. The agent-loss and reboot legs raise on failure before
        # emit, so reaching here means they passed; the removal leg must additionally
        # have a clean seam, a successful media.vm_remove, an absent VM and cleared
        # profiles; and the endpoint observation must be usable with the driver running.
        "capture_complete": ((not args.keep_vm) and vm_removal_ok and ep_ok and driver_ok
                             and stale_leg_ok),
        "vm_removal_ok": vm_removal_ok,
        "dll_sha256": wdinfo["dll_sha256"], "sys_sha256": wdinfo["sys_sha256"],
        "driver_signed": wdinfo["driver_signed"], "signer": wdinfo["signer"],
        "dll_status": wdinfo["dll_status"], "sys_status": wdinfo["sys_status"],
        "endpoint": (f"WinDivert {wdinfo['version']} kernel driver service status="
                     f"{wdinfo['driver_status'] or 'unknown'} after sc.exe start; endpoint "
                     f"protection observed concurrently with the active driver and the applied "
                     f"bounded fault as [{ep_concurrent}]; post-reboot observation [{ep_products}]; "
                     f"apply state readback={profile.state}"),
    }
    emit(args, vals)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
