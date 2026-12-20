# Localization — 173-176-host-proof-lab-evidence

## What was localized

The defect class is evidence-absence, not a code defect (04-root-cause.md).
Localization therefore names the production path each host proof must exercise,
the four artifacts each proof must update, and the executable binding that
proves the update.

## Production path (present and wired; no change required)

- `src/hyperv_mcp/networkfault.py`
  - `NetworkFaultService` — apply / status / clear / expire / reconcile.
  - `build_service` — registers `NativeBandwidthBackend`, `NetemBackend`,
    `ToxiproxyBackend`, `WinDivertBackend` from the `network_fault` manifest.
  - `NativeBandwidthHost.read_bandwidth` / `NativeBandwidthBackend` — native
    Hyper-V QoS cap apply + readback (h01).
  - `NetemBackend` + `NetemRouterClient` — netem router control (h02).
  - `ToxiproxyBackend` + `ToxiproxyControlClient` — Toxiproxy control (h03).
  - `WinDivertBackend` + `WinDivertAgentClient` + `_GuestTransport` — bounded
    guest divert template, attestation gating, fenced apply, readback state (h04).
- `src/hyperv_mcp/guest/netfault_agent.ps1` — the in-guest agent the h04
  transport invokes (attestation / apply_filter / read_filter / clear_filter).
- MCP surface `hyperv_network_fault_apply/status/clear`; watchdog
  `hyperv-mcp-network-watchdog` (`watchdog_main`) as the independent expiry
  supervisor.

## Artifacts each proof updates (the captured external state)

| issue | AC | proof doc | evidence JSON |
|---|---|---|---|
| #174 | #102 AC7 | docs/validation/h01-native-bandwidth-host-proof.md | docs/validation/capability-plan/h01-native-bandwidth-host-proof-evidence.json |
| #175 | #103 AC6 | docs/validation/h02-netem-router-host-proof.md | docs/validation/capability-plan/h02-netem-router-host-proof-evidence.json |
| #173 | #104 AC5 | docs/validation/h03-toxiproxy-host-proof.md | docs/validation/capability-plan/h03-toxiproxy-host-proof-evidence.json |
| #176 | #105 AC6 | docs/validation/h04-windivert-host-proof.md | docs/validation/capability-plan/h04-windivert-host-proof-evidence.json |

## Executable binding

- `tests/unit/test_host_proof_evidence.py` — the frozen validator (check C1).
  RED at base (14 failing assertions: the four placeholder docs, four JSONs,
  four transcript-bind checks, the secrets scan, and the capability census);
  GREEN only when each proof doc reads `Status: **executed**` with the six
  recorded axes and each evidence JSON reads `"status": "executed"` with
  non-empty, attributed, numerically coherent, secret-free claims.

## Harness (additive, scripts/host-proof/)

- `run_host_proof.py` — orchestrates h01/h03/h04; emits evidence JSON + transcript.
- `toxiproxy_fixture.py`, `toxiproxy_gateway.py` — h03 Toxiproxy lab.
- `netem_router_control.py`, `netem_traffic.py` — h02 netem router lab.

## Localization verdict

The code path is complete; the missing state is the captured external evidence
per issue. Closure is evidence capture bound by C1, plus one real
proof-discovered defect fixed in place: `NativeBandwidthHost.read_bandwidth`
read `$a.MaximumBandwidth` (null on this Hyper-V build) instead of
`$a.BandwidthSetting.MaximumBandwidth`, so the h01 readback returned null and
the service state wrongly read "cleared". Fixed in `networkfault.py`; covered
by the existing network-fault unit suite.