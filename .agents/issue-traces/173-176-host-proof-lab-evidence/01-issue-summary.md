# Issue summary — consolidated trace 173-176-host-proof-lab-evidence

## Source

Four deferrment-authority issues in `zaxbysauce/zaxby-hyperv-mcp`, each filed
from the Phase 4.6 final-critic finding FC-1 of the collated
#102+#103+#104+#105 network-fault trace (`102-103-104-105-network-fault-capability`),
adjudicated by swarm-counsel and decided by the repository owner, as the
EXPLICIT DEFERRMENT AUTHORITY for one NON-EXECUTABLE(HOST_ONLY) acceptance
criterion of that bundle (merged as PR #177):

- #174 — issue #102 AC7 — native Hyper-V bandwidth host proof (h01).
- #175 — issue #103 AC6 — netem router host proof (h02).
- #173 — issue #104 AC5 — Toxiproxy host proof (h03).
- #176 — issue #105 AC6 — WinDivert guest host proof (h04).

Anchor commit for the issues' claims: `98de2ee76b868cfd7bd25d402ed85b3eb4d3d5e2`.
Trace base: `e037767b70f909fb182b9a68c1d64f8e9ab18c09` (origin/main).

## Observed Behavior

The four host proofs are unexecuted. At base:

- docs/validation/h01-native-bandwidth-host-proof.md — `Status: **not executed**`
- docs/validation/h02-netem-router-host-proof.md — `Status: **not executed**`
- docs/validation/h03-toxiproxy-host-proof.md — `Status: **not executed**`
- docs/validation/h04-windivert-host-proof.md — `Status: **not executed**`
- docs/validation/capability-plan/h01..h04-*-evidence.json — `"status":
  "not_executed"`, `"claims": []`.

The capability itself is complete and wired: four backends in
`src/hyperv_mcp/networkfault.py`, the guest agent
`src/hyperv_mcp/guest/netfault_agent.ps1` (v2.2.0), config
`NetworkFaultPolicy`, and the MCP tools `hyperv_network_fault_apply/status/clear`.
Its control contract is proven against faked seams (tests/unit/test_h01..h04);
the achieved network effect is not yet witnessed on anything.

## Expected Behavior

After this trace, a captured, reviewable record exists for each criterion:

- #174: a native Hyper-V bandwidth cap applied to a live disposable guest via
  the adapter path; measured direction and throughput tolerance matched the
  requested profile; a baseline read-back followed a watchdog restart.
- #175: an isolated Linux-router netem impairment applied in both directions;
  the management channel survived it; expiry restored the path while the
  controller was stopped.
- #173: a Toxiproxy-backed TCP dependency fault applied to a live synthetic
  application; expiry or clear restored it.
- #176: a signed WinDivert filter applied on a disposable Windows guest through
  an approved template; its effect bounded; pass-through and cleanup held
  through agent loss, a guest reboot and VM removal.

Each record carries tool versions, topology, fixture, command transcript,
measured result and cleanup readback, with no bearer credentials or customer
traffic.

## Acceptance Criteria

- [ ] AC1: The four host proofs are executed on a disposable lab and their
  captured external state is committed: each of the four proof docs flips to
  `Status: **executed**` with the required recorded fields, and each of the
  four evidence JSONs flips to `"status": "executed"` with a non-empty
  well-formed `claims` array. Bound by the frozen validator
  tests/unit/test_host_proof_evidence.py (check C1), which also scans the eight
  artifacts for bearer credentials. Covers #174/#102 AC7, #175/#103 AC6,
  #173/#104 AC5 and #176/#105 AC6.

## Classification

VALID. The evidence is genuinely absent; the ACs are real; the capability to
witness them exists. Work = stand up a disposable lab on the Tower Hyper-V
host, run each host proof, capture the external state, and bind it with the
executable validator.

## Related Issues

- #102, #103, #104, #105 — the collated network-fault bundle (merged, PR #177)
  whose NON-EXECUTABLE(HOST_ONLY) criteria these four defer.
- #157, #158, #159 — closed predecessors of the same lineage.
- #160 — Windows testing campaign (deferred successor, higher impact,
  campaign-scale green-field; not in this cluster).