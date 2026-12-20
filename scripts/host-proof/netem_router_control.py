"""Netem router control server — host-proof harness for issue #175 (#103 AC6).

Implements the NetworkFaultService NetemRouterClient contract over real
`tc netem` qdiscs:

    POST /v1/netem/apply  {path_id, direction, impairment, generation, ttl_s?}
    POST /v1/netem/read   {path_id, direction}          -> {active, impairment}
    POST /v1/netem/clear  {path_id, direction, generation}
    GET  /health                                           (management channel)

Each direction maps to one egress interface; the impairment is written as a
netem qdisc on that interface's egress. A background expiry thread removes a
qdisc when its ttl_s elapses, so expiry restores the path even with no further
commands. Bearer auth via NETEM_ROUTER_AUTH_ENV.

Run in a container that owns the data interfaces and has NET_ADMIN + iproute2.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AUTH_ENV = os.environ.get("NETEM_ROUTER_AUTH_ENV", "HYPERV_MCP_NETEM_TOKEN")
TOKEN = os.environ.get(AUTH_ENV, "")
# direction -> egress interface name
DIRECTION_IF = {
    "client_to_service": os.environ.get("NETEM_IF_C2S", "eth0"),
    "service_to_client": os.environ.get("NETEM_IF_S2C", "eth1"),
}
# (path_id, direction) -> expiry monotonic deadline
_expiry: dict[tuple[str, str], float] = {}
# (path_id, direction) -> live generation of the installed qdisc. A clear whose
# generation is older than the live one is a stale handover: it is refused and
# the newer effect is preserved (PC-1 backend-control-endpoint fence).
_live_gen: dict[tuple[str, str], int] = {}
_lock = threading.Lock()


def _tc(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["tc"] + list(args), capture_output=True, text=True, timeout=15)


def _apply_qdisc(iface: str, impairment: dict) -> None:
    spec = ["qdisc", "add", "dev", iface, "root", "netem"]
    if "delay" in impairment:
        spec += ["delay", f"{impairment['delay']}ms"]
    if "loss" in impairment:
        spec += ["loss", f"{impairment['loss']}%"]
    if "rate" in impairment:
        spec += ["rate", f"{impairment['rate']}bit"]
    if "reorder" in impairment:
        spec += ["reorder", f"{impairment['reorder']}%"]
    _tc(*spec)


def _del_qdisc(iface: str) -> None:
    _tc("qdisc", "del", "dev", iface, "root")


def _read_qdisc(iface: str) -> dict:
    proc = _tc("qdisc", "show", "dev", iface, "root")
    out = proc.stdout
    if "netem" not in out:
        return {"active": False, "impairment": {}}
    imp: dict = {}
    m = re.search(r"delay ([0-9.]+)ms", out)
    if m:
        imp["delay"] = float(m.group(1))
    m = re.search(r"loss ([0-9.]+)%", out)
    if m:
        imp["loss"] = float(m.group(1))
    m = re.search(r"rate ([0-9.]+) [KMG]?bit", out)
    if m:
        imp["rate"] = float(m.group(1))
    m = re.search(r"reorder ([0-9.]+)%", out)
    if m:
        imp["reorder"] = float(m.group(1))
    return {"active": True, "impairment": imp}


def _expiry_loop() -> None:
    while True:
        now = time.monotonic()
        with _lock:
            due = [k for k, d in _expiry.items() if d <= now]
            for k in due:
                del _expiry[k]
                _live_gen.pop(k, None)
        for path_id, direction in due:
            iface = DIRECTION_IF.get(direction)
            if iface:
                _del_qdisc(iface)
        time.sleep(0.5)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # noqa: A003
        pass

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        if not TOKEN:
            return True
        return self.headers.get("Authorization", "") == "Bearer " + TOKEN

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0) or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except Exception:
            return {}

    def do_GET(self):  # noqa: N802
        if self.path == "/health":
            self._send(200, {"ok": True, "role": "management"})
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if not self._authorized():
            self._send(403, {"error": "forbidden"})
            return
        body = self._read_body()
        path_id = str(body.get("path_id", ""))
        direction = str(body.get("direction", ""))
        iface = DIRECTION_IF.get(direction)
        if iface is None:
            self._send(400, {"error": f"unknown direction {direction!r}"})
            return
        if self.path == "/v1/netem/apply":
            impairment = body.get("impairment") or {}
            _apply_qdisc(iface, impairment)
            ttl = body.get("ttl_s")
            generation = int(body.get("generation", 0) or 0)
            with _lock:
                _live_gen[(path_id, direction)] = generation
                if ttl:
                    _expiry[(path_id, direction)] = time.monotonic() + float(ttl)
            self._send(200, {"applied": True, "direction": direction,
                             "impairment": impairment, "generation": generation})
            return
        if self.path == "/v1/netem/read":
            payload = _read_qdisc(iface)
            with _lock:
                payload["generation"] = _live_gen.get((path_id, direction), 0)
            self._send(200, payload)
            return
        if self.path == "/v1/netem/clear":
            generation = int(body.get("generation", 0) or 0)
            with _lock:
                live = _live_gen.get((path_id, direction), 0)
            if generation < live:
                # Stale handover: refuse and preserve the newer effect (PC-1).
                self._send(409, {"error": "stale_generation", "generation": generation,
                                 "live_generation": live, "direction": direction})
                return
            _del_qdisc(iface)
            with _lock:
                _expiry.pop((path_id, direction), None)
                _live_gen.pop((path_id, direction), None)
            self._send(200, {"cleared": True, "direction": direction, "generation": generation})
            return
        self._send(404, {"error": "not found"})


def main() -> None:
    port = int(os.environ.get("NETEM_ROUTER_PORT", "9091"))
    threading.Thread(target=_expiry_loop, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()