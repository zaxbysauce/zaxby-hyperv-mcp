"""Traffic probe for the netem router host proof (issue #175 / #103 AC6).

Measures TCP round-trip latency from a client container to a server container
through the netem router, so an applied impairment is witnessed as added
latency / loss in the affected direction.

    python netem_traffic.py server --port 7000
    python netem_traffic.py probe  --host 10.10.20.3 --port 7000 --samples 12
"""

from __future__ import annotations

import argparse
import socket
import statistics
import time


def server(port: int) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(32)
    while True:
        conn, _ = srv.accept()
        try:
            conn.settimeout(5)
            data = conn.recv(4096)
            if data:
                conn.sendall(data)
        finally:
            conn.close()


def probe(host: str, port: int, samples: int) -> None:
    latencies = []
    failures = 0
    for _ in range(samples):
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=5) as sock:
                sock.sendall(b"ping")
                sock.recv(4096)
            latencies.append((time.perf_counter() - start) * 1000.0)
        except OSError:
            failures += 1
    if latencies:
        print("latencies_ms=" + ",".join(f"{x:.2f}" for x in latencies))
        print(f"mean_ms={statistics.mean(latencies):.2f} max_ms={max(latencies):.2f} "
              f"n={len(latencies)} failures={failures}")
    else:
        print(f"mean_ms=nan max_ms=nan n=0 failures={failures}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["server", "probe"])
    ap.add_argument("--host", default="10.10.20.3")
    ap.add_argument("--port", type=int, default=7000)
    ap.add_argument("--samples", type=int, default=12)
    args = ap.parse_args()
    if args.mode == "server":
        server(args.port)
    else:
        probe(args.host, args.port, args.samples)


if __name__ == "__main__":
    main()
