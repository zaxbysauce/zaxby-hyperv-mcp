"""Non-fatal CI diagnostic: drive the b03 auto-start path directly.

Runs inside the pinned Windows container image (the repo is already COPYed
to C:\\src). It loads a minimal config, calls stdio_proxy.ensure_controller
(the exact entry the flagless proxy uses), then reports the port state, the
controller log's existence and content, and — independently — whether the
controller module can start and listen at all in this container. The last
check isolates a controller-startup failure from a job-escape/spawn failure.
Workflow marks the step non-fatal.
"""
import glob
import json
import os
import socket
import subprocess
import sys
import time

from hyperv_mcp import stdio_proxy
from hyperv_mcp.config import Config

PORT = 49777
DIRECT_PORT = 49778
CFG = r"C:\Windows\Temp\b03probe-cfg.json"

with open(CFG, "w") as f:
    json.dump({"http": {"port": PORT}, "audit_log_path": r"C:\Windows\Temp\b03probe-audit.jsonl"}, f)
os.environ["HYPERV_MCP_CONFIG"] = CFG
os.environ["HYPERV_MCP_HTTP_TOKEN"] = "probe-token"

cfg = Config.load()
print("cfg port:", cfg.http.port, "host:", cfg.http.host)
print("LOCALAPPDATA:", os.environ.get("LOCALAPPDATA"))
log_path = os.path.join(
    os.environ.get("LOCALAPPDATA", ""), "hyperv-mcp", f"http-controller-{PORT}.log"
)
try:
    stdio_proxy.ensure_controller(cfg)
    print("PROBE: ensure_controller returned OK")
except Exception as exc:  # noqa: BLE001 - diagnostic
    print("PROBE refused:", type(exc).__name__, str(exc)[:900])
print("log exists:", os.path.exists(log_path), log_path)
if os.path.exists(log_path):
    print("LOG CONTENT:", repr(open(log_path, encoding="utf-8", errors="replace").read()[:2000]))
for pat in (f"C:\\**\\http-controller-{PORT}.log", f"hyperv-mcp/http-controller-{PORT}.log"):
    for lg in glob.glob(pat, recursive=True):
        print("LOG", lg, repr(open(lg, encoding="utf-8", errors="replace").read()[:1500]))
try:
    with socket.create_connection(("127.0.0.1", PORT), timeout=2):
        print("port listening:", True)
except OSError as e:
    print("port listening:", False, e)

# Isolation: can the controller module start and listen at all here, spawned
# plainly (no job, no WMI)? A True here proves the controller itself is fine
# and the autostart failure is a spawn/job-escape problem, not a startup crash.
print("--- direct controller isolation ---")
proc = subprocess.Popen(
    [sys.executable, "-m", "hyperv_mcp.http_entry", "--host", "127.0.0.1", "--port", str(DIRECT_PORT)],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    text=True,
)
deadline = time.monotonic() + 15
listening = False
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", DIRECT_PORT), timeout=1):
            listening = True
            break
    except OSError:
        if proc.poll() is not None:
            break
        time.sleep(0.25)
print("direct controller listening:", listening, "poll:", proc.poll())
if not listening and proc.stdout is not None:
    # Terminate first so the pipe reaches EOF; read() alone would block on a
    # controller that stays alive without ever listening (and this probe runs
    # before the suite with no step-level timeout).
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:  # noqa: BLE001 - diagnostic
        proc.kill()
    print("direct controller output:", repr(proc.stdout.read()[:1500]))
proc.terminate()
try:
    proc.wait(timeout=5)
except Exception:  # noqa: BLE001 - diagnostic
    proc.kill()
