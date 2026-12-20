# Toxiproxy host proof (issue #104 AC5)

Status: **executed**. The host-only acceptance leg was run on a disposable lab
on the Tower Hyper-V host against a real Toxiproxy 2.13.0 deployment, driven
through the real `NetworkFaultService` toxiproxy backend over an authenticated
control gateway. No efficacy claim beyond the captured measurements is made.

Recorded host: Tower, Windows, Hyper-V host; Docker 29.10.2; Toxiproxy server
2.13.0 (linux-amd64) in container `toxi-lab-173`.

Recorded guest: none — this is a proxy-level proof; no guest VM is involved.

Recorded topology: synthetic TCP dependency `synthdep`, listener
127.0.0.1:15000 -> upstream 127.0.0.1:16000, inside container `toxi-lab-173`;
control gateway at http://127.0.0.1:18474 (bearer-authenticated), adapting the
`ToxiproxyControlClient` contract to native Toxiproxy.

Recorded fixture: `scripts/host-proof/toxiproxy_fixture.py` — a TLS echo
backend plus a client that measures round-trip latency through the listener over
a real TLS handshake (self-signed `synthdep` cert), so the toxic is applied to
an encrypted stream rather than a plain TCP ping;
`scripts/host-proof/toxiproxy_gateway.py` — the authenticated control gateway;
`scripts/host-proof/run_host_proof.py h03` — the orchestrator that drives
`build_service` + `apply`/`status`/`clear`.

Measured result: baseline TLS client mean 5.10 ms (max 14.50 ms, n=8); a bounded
latency toxic (500 ms, jitter 0) applied and read back
(`latency_downstream`); degraded TLS client mean 1006.57 ms (max 1008.41 ms,
n=8), i.e. +1001.47 ms attributable to the toxic on the encrypted stream; after
clear, recovery TLS client mean 3.35 ms (max 7.52 ms, n=8). Profile path
`toxiproxy:listener:synthdep`, generation 1, state applied -> cleared. The
service configured and read back TLS passthrough mode (`mode=tls_passthrough`);
direct, QUIC, main-process and native paths are excluded from the impairment.

Cleanup readback: `clear` returned state `cleared` with `toxics=[]`; a stale
clear at generation 0 was refused (`NetworkFaultConflict`), and the control
gateway refused a stale-generation toxic removal with HTTP 409 while preserving
the live toxic; the proxy's toxic list read back empty. The TLS fixture is a
disposable self-signed cert/key generated at runtime into the gitignored
`scripts/host-proof/tls` dir (not committed); the `synthdep` proxy and the TLS
echo upstream are created idempotently by the proof, and the container, proxy,
backend and state database were removed after the run by the committed
`scripts/host-proof/lab-lifecycle.sh` teardown. No bearer credentials or customer
traffic were recorded.

Transcript: docs/validation/transcripts/h03-toxiproxy-host-proof.txt.
Evidence: docs/validation/capability-plan/h03-toxiproxy-host-proof-evidence.json.