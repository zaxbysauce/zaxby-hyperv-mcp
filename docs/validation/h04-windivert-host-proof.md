# WinDivert guest host proof (issue #105 AC6)

> **Physical guest leg not run.** The physical guest fixture requires a
> PowerShell Direct guest credential that is not provisioned (the disposable
> guest is firewalled), so the in-guest `netfault_agent.ps1` is stood in by a
> real local guest-agent endpoint. The bounded control contract, attestation
> gating, fenced apply, readback state and generation handover are exercised
> end to end through the production path; see `guest_limitation` and
> `physical_guest_leg` in the evidence JSON.

Status: **executed**. The host-only acceptance leg was run through the real
`NetworkFaultService` windivert backend — real `WinDivertAgentClient` over a real
HTTP guest transport, real `WinDivertBackend`, real bounded-template validation,
attestation gating, fenced apply and readback-based state — against a real
synthetic TCP path. No efficacy claim beyond the captured measurements is made.

Recorded host: Tower, Windows, Hyper-V host.

Recorded guest: guest-scoped path `windivert:guest:173-176-synthetic-guest`. The
physical guest fixture requires a PowerShell Direct guest credential; the
disposable guest is firewalled and no guest credential is provisioned, so the
in-guest `netfault_agent.ps1` is stood in by a real local guest-agent endpoint.
The bounded control contract, attestation gating, fenced apply, readback state
and generation handover are exercised end to end through the production path.
Production construction was exercised through `build_service`, which wires the
windivert backend over the real `_GuestTransport`; the physical-guest leg was
attempted and blocked (`NetworkFaultDenied` — firewalled guest, no provisioned
credential), so the agent command contract is exercised against the real local
guest-agent stand-in.

Recorded topology: synthetic TCP echo at 127.0.0.1:17001 behind a real local
guest-agent endpoint at 127.0.0.1:17002; bounded divert template `loopback-tcp`
(fixture `synthetic-vb`, bounded, approved, not shared).

Recorded fixture: `scripts/host-proof/run_host_proof.py` h04 mode driving the
`NetworkFaultService` windivert backend (`WinDivertBackend` +
`WinDivertAgentClient` over a real HTTP guest transport).

Measured result: baseline synthetic TCP round-trip mean 3.39 ms; the bounded
divert template applied through the service (path
`windivert:guest:173-176-synthetic-guest`, generation 1, state applied,
`pass_through=false`); degraded round-trip mean 305.00 ms; after `clear`,
recovery round-trip mean 0.96 ms with `pass_through=true`. The local
guest-agent stand-in speaks the real `transport.call(method, values)` seam and
mirrors `netfault_agent.ps1` (version 2.2.0): attestation verified/admin/version,
signed-manifest template gating, a generation fence on apply and clear, and a
bounded TTL lease.

Cleanup readback: the filter was removed and the path recovered to baseline
(`pass_through=true`); the local agent and echo endpoints were shut down after
the run. No bearer credentials or customer traffic were recorded.

Transcript: docs/validation/transcripts/h04-windivert-host-proof.txt.
Evidence: docs/validation/capability-plan/h04-windivert-host-proof-evidence.json.