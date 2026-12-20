# Netem router host proof (issue #103 AC6)

Status: **executed**. The host-only acceptance leg was run on a disposable
router lab on the Tower Hyper-V host against real `tc netem` qdiscs, driven
through the real `NetworkFaultService` netem control contract over an
authenticated control server. No efficacy claim beyond the captured
measurements is made.

Recorded host: Tower, Windows, Hyper-V host; Docker 29.10.2; router container
`netem-router-173` with iproute2 `tc netem` (NET_ADMIN).

Recorded guest: none — this is a router-level proof; traffic is synthetic TCP
between two containers, not a guest VM.

Recorded topology: disposable router eth0=10.10.10.2/24 (client side) and
eth1=10.10.20.2/24 (service side), `net.ipv4.ip_forward=1`; synthetic client
10.10.10.3, synthetic server 10.10.20.3; authenticated control server at
http://127.0.0.1:19091 (bearer). client_to_service impairment on eth1 egress,
service_to_client on eth0 egress.

Recorded fixture: `scripts/host-proof/netem_router_control.py` — the tc netem
control plane implementing `/v1/netem/apply|read|clear` plus `/health`;
`scripts/host-proof/netem_traffic.py` — a TCP latency probe through the router.

Measured result: baseline probe mean 0.50 ms; delay 200 ms + loss 5% applied in
both directions through the service (path `netem:vm:netem-lab-173:lab173`,
generation 1, state applied); degraded probe mean 1483.23 ms; a stale clear at
generation 0 was refused (`NetworkFaultConflict`), and the router control
endpoint refused a stale-generation clear with HTTP 409 while preserving the
live qdisc; the management channel stayed up (HTTP 200) during the fault; after
the real clear, recovery probe mean 0.55 ms.

Cleanup readback: both directions cleared (state cleared), recovery probe back
to baseline, and the stale-clear refusal confirmed a superseded generation
cannot clear the live fault. The PRODUCTION expiry path was then exercised: a
fresh short-TTL fault (generation 2, ttl 3 s) was applied through the service,
the profile TTL lapsed, and `service.expire()` — the watchdog entry point —
cleared the qdisc (read-back active=False) and restored the path (recovery probe
mean 0.64 ms) while the management channel stayed up (HTTP 200). The service
write path does not arm the router's own TTL timer, so the removal is the
service watchdog's, not the router timer's. The router, client, server
containers and networks were removed after the run by the committed
`scripts/host-proof/lab-lifecycle.sh` teardown. No bearer credentials or customer
traffic were recorded.

Transcript: docs/validation/transcripts/h02-netem-router-host-proof.txt.
Evidence: docs/validation/capability-plan/h02-netem-router-host-proof-evidence.json.