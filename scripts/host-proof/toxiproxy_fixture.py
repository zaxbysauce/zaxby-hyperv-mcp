"""Synthetic fixture for the Toxiproxy host proof (issue #173 / #104 AC5).

A minimal TCP echo backend plus a client that measures round-trip latency
through a Toxiproxy listener. Used to witness client-side degradation under a
bounded toxic and recovery after its removal. With ``--tls`` the session is a
real TLS handshake (VB/Electron-shaped), so the toxic is applied to an
encrypted stream rather than a plain TCP ping.

    python toxiproxy_fixture.py backend --port 16000 [--tls --cert C --key K]
    python toxiproxy_fixture.py client  --port 15000 --requests 12 [--tls --cert C --key K]
"""

from __future__ import annotations

import argparse
import socket
import ssl
import statistics
import time


def _server_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx


def _client_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def backend(port: int, tls: bool, cert: str, key: str) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    if tls:
        srv = _server_context(cert, key).wrap_socket(srv, server_side=True)
    while True:
        conn, _ = srv.accept()
        try:
            conn.settimeout(5)
            data = conn.recv(4096)
            if data:
                conn.sendall(data)
        finally:
            conn.close()


def client(port: int, requests: int, tls: bool, cert: str, key: str) -> None:
    latencies = []
    ctx = _client_context() if tls else None
    for _ in range(requests):
        start = time.perf_counter()
        with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
            sock = ctx.wrap_socket(raw, server_hostname="synthdep") if ctx is not None else raw
            try:
                sock.sendall(b"ping")
                sock.recv(4096)
            finally:
                sock.close()
        latencies.append((time.perf_counter() - start) * 1000.0)
    print("latencies_ms=" + ",".join(f"{x:.2f}" for x in latencies))
    print(f"mean_ms={statistics.mean(latencies):.2f} max_ms={max(latencies):.2f} n={len(latencies)}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["backend", "client"])
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--requests", type=int, default=12)
    ap.add_argument("--tls", action="store_true")
    ap.add_argument("--cert", default="")
    ap.add_argument("--key", default="")
    args = ap.parse_args()
    if args.mode == "backend":
        backend(args.port, args.tls, args.cert, args.key)
    else:
        client(args.port, args.requests, args.tls, args.cert, args.key)


if __name__ == "__main__":
    main()
