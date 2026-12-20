"""Toxiproxy control gateway — host-proof harness for issue #173 (#104 AC5).

Adapts the NetworkFaultService ToxiproxyControlClient contract to a real
Toxiproxy server. The control client speaks:

    POST {base}/v1/proxies/{proxy_id}/toxics      body {toxic:{type,**attrs}, generation}
    GET  {base}/v1/proxies/{proxy_id}             -> {toxics:[...]}
    POST {base}/v1/proxies/{proxy_id}/toxics/remove  body {toxic_name, generation}

Native Toxiproxy speaks /proxies and /proxies/{name}/toxics. This gateway
translates between the two and enforces the bearer token named by
TOXIPROXY_GATEWAY_AUTH_ENV (the same env var the control client reads via
network_fault.toxiproxy_auth_env). It forwards to a real Toxiproxy at
TOXIPROXY_UPSTREAM (default http://127.0.0.1:8474), authenticating with
TOXIPROXY_AUTH_TOKEN when set.

Run inside the same network namespace as the Toxiproxy server so the forward
leg stays on loopback.
"""

from __future__ import annotations

import json
import os
import threading as _threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM = os.environ.get("TOXIPROXY_UPSTREAM", "http://127.0.0.1:8474").rstrip("/")
AUTH_ENV = os.environ.get("TOXIPROXY_GATEWAY_AUTH_ENV", "HYPERV_MCP_TOXIPROXY_TOKEN")
GATEWAY_TOKEN = os.environ.get(AUTH_ENV, "")
UPSTREAM_TOKEN = os.environ.get("TOXIPROXY_AUTH_TOKEN", "")

# proxy_id -> live generation of the installed toxic. A remove whose generation
# is older than the live one is a stale handover: refused, newer effect kept (PC-1).
_live_gen: dict[str, int] = {}
_live_lock = _threading.Lock()


def _upstream(method: str, path: str, body: dict | None) -> tuple[int, dict]:
    url = UPSTREAM + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if UPSTREAM_TOKEN:
        req.add_header("Authorization", "Bearer " + UPSTREAM_TOKEN)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, (json.loads(raw) if raw else {})
        except Exception:
            return exc.code, {"raw": raw.decode("utf-8", "replace")}


class Gateway(BaseHTTPRequestHandler):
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
        if not GATEWAY_TOKEN:
            return True
        got = self.headers.get("Authorization", "")
        return got == "Bearer " + GATEWAY_TOKEN

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0) or 0)
        if not length:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except Exception:
            return {}

    def do_GET(self):  # noqa: N802
        if not self._authorized():
            self._send(403, {"error": "forbidden"})
            return
        # GET /v1/proxies/<id> -> native GET /proxies/<id>
        parts = [p for p in self.path.split("/") if p]
        if len(parts) == 3 and parts[0] == "v1" and parts[1] == "proxies":
            code, body = _upstream("GET", "/proxies/" + parts[2], None)
            if code == 200 and isinstance(body, dict):
                self._send(200, {"toxics": body.get("toxics", []), "proxy": body})
            else:
                self._send(code, body)
            return
        self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if not self._authorized():
            self._send(403, {"error": "forbidden"})
            return
        parts = [p for p in self.path.split("/") if p]
        body = self._read_body()
        # POST /v1/proxies/<id>/toxics -> native POST /proxies/<id>/toxics
        if len(parts) == 4 and parts[0] == "v1" and parts[1] == "proxies" and parts[3] == "toxics":
            toxic = body.get("toxic") or {}
            generation = int(body.get("generation", 0) or 0)
            native = {"type": toxic.get("type"), "attributes": {k: v for k, v in toxic.items() if k != "type"}}
            code, up = _upstream("POST", "/proxies/" + parts[2] + "/toxics", native)
            if code == 200:
                with _live_lock:
                    _live_gen[parts[2]] = generation
            self._send(code, up)
            return
        # POST /v1/proxies/<id>/toxics/remove -> native DELETE /proxies/<id>/toxics/<name>
        # The control contract removes by toxic TYPE; real Toxiproxy names each
        # toxic "<type>_<stream>". Translate: delete every toxic whose name is
        # the given type or is prefixed by it.
        if len(parts) == 5 and parts[0] == "v1" and parts[1] == "proxies" and parts[3] == "toxics" and parts[4] == "remove":
            name = body.get("toxic_name")
            if not name:
                self._send(400, {"error": "toxic_name required"})
                return
            generation = int(body.get("generation", 0) or 0)
            with _live_lock:
                live = _live_gen.get(parts[2], 0)
            if generation < live:
                # Stale handover: refuse and preserve the newer toxic (PC-1).
                self._send(409, {"error": "stale_generation", "generation": generation,
                                 "live_generation": live, "proxy_id": parts[2]})
                return
            _code, current = _upstream("GET", "/proxies/" + parts[2], None)
            toxics = current.get("toxics", []) if isinstance(current, dict) else []
            prefix = str(name)
            targets = [t.get("name") for t in toxics
                       if isinstance(t, dict) and t.get("name") and
                       (t.get("name") == prefix or str(t.get("name")).startswith(prefix + "_"))]
            removed = []
            for tname in targets:
                _c, _u = _upstream("DELETE", "/proxies/" + parts[2] + "/toxics/" + urllib.parse.quote(str(tname)), None)
                removed.append(tname)
            with _live_lock:
                _live_gen.pop(parts[2], None)
            self._send(200, {"removed": removed, "toxic_name": name, "generation": generation})
            return
        self._send(404, {"error": "not found"})


def main() -> None:
    port = int(os.environ.get("TOXIPROXY_GATEWAY_PORT", "9090"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Gateway)
    server.serve_forever()


if __name__ == "__main__":
    main()
