"""Non-fatal CI diagnostic: drive the b03 auto-start path directly.

Runs inside the pinned Windows container image (the repo is already COPYed
to C:\\src). It loads a minimal config, calls stdio_proxy.ensure_controller
(the exact entry the flagless proxy uses), then reports the port state and
dumps the controller log if one exists. Workflow marks the step non-fatal.
"""
import glob
import json
import os
import socket

from hyperv_mcp.config import Config
from hyperv_mcp import stdio_proxy

PORT = 49777
CFG = r"C:\Windows\Temp\b03probe-cfg.json"

with open(CFG, "w") as f:
    json.dump({"http": {"port": PORT}, "audit_log_path": r"C:\Windows\Temp\b03probe-audit.jsonl"}, f)
os.environ["HYPERV_MCP_CONFIG"] = CFG
os.environ["HYPERV_MCP_HTTP_TOKEN"] = "probe-token"

cfg = Config.load()
print("cfg port:", cfg.http.port, "host:", cfg.http.host)
try:
    stdio_proxy.ensure_controller(cfg)
    print("PROBE: ensure_controller returned OK")
except Exception as exc:  # noqa: BLE001 - diagnostic
    print("PROBE refused:", type(exc).__name__, str(exc)[:900])
try:
    with socket.create_connection(("127.0.0.1", PORT), timeout=2):
        print("port listening: True")
except OSError as e:
    print("port listening: False", e)
for pat in ("C:\\**\\http-controller-%d.log" % PORT, "hyperv-mcp/http-controller-%d.log" % PORT):
    for lg in glob.glob(pat, recursive=True):
        print("LOG", lg, repr(open(lg, encoding="utf-8", errors="replace").read()[:1500]))
