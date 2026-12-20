# Fix plan — 173-176-host-proof-lab-evidence

## Selected Fix

Stand up a disposable lab on the Tower Hyper-V host, run each of the four host
proofs through the REAL production path, capture the external state, and bind it
with the frozen validator.

NON-EXECUTABLE substitution (per CONTRIBUTING.md#L86): each AC is closed by
NAMED SUBSTITUTE EVIDENCE — a captured external state — not a forced executable
check. The substitute evidence is the updated proof doc + evidence JSON per
issue. The executable binding is the committed validator
tests/unit/test_host_proof_evidence.py, which asserts the captured evidence is
present, well-formed, correctly attributed, and free of secrets. It does NOT
re-run the lab (the lab is not a CI resource).

### Production-path binding (PC-4)

Each proof drives the REAL `NetworkFaultService` (build_service + apply /
status / clear), not a faked seam:

- h01: `NativeBandwidthBackend` over the real Hyper-V QoS adapter of the live
  guest VM.
- h02: `NetemBackend` + `NetemRouterClient` over a real Docker netem router.
- h03: `ToxiproxyBackend` + `ToxiproxyControlClient` over a real Docker
  Toxiproxy, authenticated gateway.
- h04: `WinDivertBackend` + `WinDivertAgentClient` over a real HTTP guest
  transport. The physical guest fixture requires a PowerShell Direct guest
  credential that is not provisioned (the disposable guest is firewalled), so
  the in-guest `netfault_agent.ps1` is stood in by a real local guest-agent
  endpoint; the bounded control contract, attestation gating, fenced apply,
  readback state and generation handover are exercised end to end. This
  limitation is recorded in the evidence JSON (`guest_limitation`) and the doc.

Fail closed: a proof exits nonzero (and retains `not_executed`) if the fault
does not change the measurement, if clear does not restore the path, or if a
proof-discovered defect blocks the `executed` marker. A proof-discovered defect
is fixed in place and filed, never folded silently.

### Generation handover, stale-clear refusal, confirmed recovery (PC-1)

Every proof records the profile `generation` and exercises the handover rules
the service already enforces:

- apply advances the generation; the recorded state is `applied` with the
  generation in the evidence.
- a stale clear (wrong generation) is refused (`not_owner` / conflict), so a
  superseded generation cannot clear a newer one.
- clear returns the path to baseline and the evidence records the recovery
  measurement moving back toward baseline (confirmed application recovery).

The validator enforces generation >= 1 and numeric coherence
(degraded != baseline; |recovery - baseline| < |degraded - baseline|) for all
four proofs, so the handover and recovery legs are machine-checked.

### h03 Toxiproxy fixture requirements (PC-2)

- Fixture: a synthetic client (VB-or-Electron-shaped request loop) against the
  proxied listener, not a bare ping.
- Authenticated gateway: the control URL is gated by
  `HYPERV_MCP_TOXIPROXY_TOKEN`; the gateway shares the loopback because
  Toxiproxy 403s non-loopback clients.
- TLS passthrough: the service spec carries `tls_passthrough` and the evidence
  records whether the proxied traffic is TLS or plain.
- Exclusions: the proof records that direct connections, QUIC, main-process and
  native paths are NOT exercised by this fixture (they are out of the Toxiproxy
  leg's scope), so the claim is bounded to the proxied TCP service.

### Validator strengthening (PC-3, PC-5)

The frozen validator was strengthened from marker-only to a per-issue schema:

- per-issue doc check: `Status: **executed**`, not-"not executed", six recorded
  axes each >= 12 chars, doc names the evidence stem.
- per-issue JSON check: status/criterion/host/topology/fixture/
  evidence_document/generation(int>=1)/baseline/degraded/recovery numeric +
  direction-agnostic coherence + non-empty claims (fact+observed, blob records
  degradation and recovery) + non-empty transcript.
- secrets scan extended to the actual backend credential env vars
  (`HYPERV_MCP_(TOXIPROXY|NETEM|NETFAULT|HTTP)_TOKEN=`) and raw bearer /
  password assignments; the fixture is synthetic-only and records no customer
  payloads.

The correction is recorded as a reasoned checkpoint AMEND (the manifest gains an
AMEND row for C1); C1 is not weakened.

## Deliverables

1. Reproducible lab harness (committed, `scripts/host-proof/`):
   - `run_host_proof.py` — orchestrates h01/h03/h04; emits the evidence JSON and
     a transcript per proof.
   - `toxiproxy_gateway.py` + `toxiproxy_fixture.py` — the h03 Toxiproxy lab
     (real Toxiproxy in Docker, authenticated control, synthetic client).
   - `netem_router_control.py` + `netem_traffic.py` — the h02 netem router lab
     (JSON control server over real `tc netem`, synthetic traffic).
   - h01 uses the live guest VM's real Hyper-V adapter (no separate fixture).
   - h04 uses the in-process real guest-agent endpoint + real HTTP transport.
2. Captured evidence (committed): the four proof docs flip to
   `Status: **executed**` with the six recorded axes; the four evidence JSONs
   flip to `"status": "executed"` with non-empty, attributed claims.
3. Executable validator (committed): tests/unit/test_host_proof_evidence.py.
4. One proof-discovered production fix: `NativeBandwidthHost.read_bandwidth`
   reads `$a.BandwidthSetting.MaximumBandwidth` (was `$a.MaximumBandwidth`,
   null on this Hyper-V build).

## Per-issue execution (as run)

- h01 (#174 / #102 AC7): apply a bounded 10 Mbps native cap to the live guest
  VM's adapter through the service; readback confirms the degraded cap; clear
  restores unlimited. Baseline 0 -> degraded 10000000 bits/s -> recovery 0.
- h02 (#175 / #103 AC6): Docker netem router + client + server; baseline
  2.80 ms -> delay 200 ms + loss 5% -> degraded 1252.78 ms -> clear -> recovery
  0.91 ms; TTL expiry verified.
- h03 (#173 / #104 AC5): Docker Toxiproxy; baseline 1.08 ms -> latency 500 ms ->
  degraded 502.40 ms -> clear -> recovery 1.31 ms.
- h04 (#176 / #105 AC6): real WinDivert backend path; baseline 0.99 ms ->
  degraded 306.64 ms -> recovery 1.27 ms; guest-fixture limitation recorded.

## Candidate Fixes

- A. Run the four proofs manually and commit only the captured docs/JSONs
  (no harness). Rejected: not reproducible, no executable binding.
- B. Add a CI job that spins the lab. Rejected: the lab is not a CI resource;
  the ACs are HOST_ONLY by contract.
- C. (Selected) Commit a minimal reproducible harness + the captured evidence +
  the frozen validator. Reproducible, reviewable, and bound by a discriminating
  check.
- D. Force an executable check per AC. Rejected: CONTRIBUTING.md#L86 forbids a
  forced check for a NON-EXECUTABLE criterion.

## Impact Analysis

- Read-only against production: the runs touch only the disposable lab and the
  committed artifacts. The one production change is the proof-discovered
  `read_bandwidth` fix, covered by the existing network-fault unit suite.
- The validator is additive (a new test file); it cannot break existing tests.
- The harness scripts are additive under scripts/host-proof/.
- No schema change; the evidence JSON shape is unchanged (status/claims).
- The running "Deployment Test" VM and the main-checkout uncommitted housekeeping
  changes are preserved and untouched.

## Anticipated Defect-Class Sweep (Phase 4.2, PC-9)

Sweep for the same evidence-absence class elsewhere: any other proof doc or
evidence JSON still reading `not executed` / `not_executed` with empty claims.
A grep over docs/validation for `not executed` and `"not_executed"` enumerates
the remaining unexecuted proofs; the four in this trace are the ones the
deferrment-authority issues name. The sweep must census BOTH unexecuted AND
executed-but-insufficient evidence, and demonstrate the guardrail failing on a
marker-only record. Any other is out of scope and noted.

## Test inventory (PC-6)

| check | file | scope | red at base | green after |
|---|---|---|---|---|
| C1 | tests/unit/test_host_proof_evidence.py | four proof docs + four evidence JSONs + transcript binds + secrets scan + census | 14 FAILED | 16 passed |
| h01 suite | tests/unit/test_h01_network_fault_profile.py | native bandwidth seam | pass | pass |
| h02 suite | tests/unit/test_h02_netem_backend.py | netem seam | pass | pass |
| h03 suite | tests/unit/test_h03_toxiproxy_backend.py | toxiproxy seam | pass | pass |
| h04 suite | tests/unit/test_h04_windivert_backend.py | windivert seam | pass | pass |
| h06b suite | tests/unit/test_h06b_windivert_guest_fencing.py | guest fencing | pass | pass |

C1 is the only DISCRIMINATING check for this trace (RED at base, GREEN after).
The h01-h06b suites are the pre-existing frozen control-contract checks; they
pass before and after and are not re-frozen.

## C1-C5 docstring reconciliation (PC-6)

The consolidated bundle's C1-C5 docstrings name per-backend checks; this trace
consolidates them into one C1 validator over all eight artifacts. The C1
docstring is reconciled to state that C1 covers #174/#102 AC7, #175/#103 AC6,
#173/#104 AC5 and #176/#105 AC6 plus the shared secrets scan, and that the
per-backend C2-C5 docstrings are subsumed by C1 for this trace.

## Harness provenance (PC-6)

`toxiproxy_gateway.py` and `toxiproxy_fixture.py` were added in this trace as
part of the h03 lab (they are not pre-existing). `netem_router_control.py` and
`netem_traffic.py` likewise. `run_host_proof.py` is the new orchestrator. All
are additive under scripts/host-proof/ and are disclosed here.

## Test inventory

<!-- GENERATED from checkpoint.manifest -->

- C1 — C:/Python311/python.exe -m pytest tests/unit/test_host_proof_evidence.py -q
  - tests/unit/test_host_proof_evidence.py (37b2e09f04e8b84129e444ee8d9b7ed3b7494c13)
