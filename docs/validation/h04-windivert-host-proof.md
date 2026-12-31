# WinDivert guest host proof (issue #105 AC6)

Status: **executed**. The physical guest leg ran on a real disposable Windows 11
guest (W11) on the Tower Hyper-V host, driven through the real production path
(build_service -> WinDivertBackend -> WinDivertAgentClient -> _GuestTransport ->
PowerShell Direct -> in-guest netfault_agent.ps1 -> WinDivert 2.2.0 loopback-TCP
drop fixture). No efficacy claim beyond the captured measurements is made.

Recorded host: Tower, Windows, Hyper-V host; guest W11 reached over PowerShell Direct.

Recorded guest: W11 (Windows 11 disposable guest), in-guest netfault_agent.ps1 v2.2.0 over PowerShell Direct.

Recorded topology: guest-scoped windivert path windivert:guest:8ce815c3-30b4-4c95-85d1-0f1d78a2635c; guest-internal synthetic TCP echo 127.0.0.1:17001 behind a real WinDivert 2.2.0 loopback-TCP drop filter.

Recorded fixture: in-guest netfault_agent.ps1 + WinDivert 2.2.0 loopback-TCP drop fixture (filter 'tcp.DstPort == 17001 or tcp.SrcPort == 17001'), signed-manifest gated.

Measured result: baseline 12.04 ms -> degraded 1506.98 ms -> recovery 10.31 ms; the bounded loopback-TCP drop degraded the guest-internal path and clear restored it. The degraded mean reflects a live drop filter measured as connect timeouts, not a slow round trip; if the apply-path droploop is torn down with the elevated guest session before the path is measurably degraded, the degraded leg relaunches it before measuring.

Cleanup readback: pass_through after abrupt drop-filter termination; probe 8.58 ms (pre-termination 1513.74 ms with 7 connect timeouts); this terminates the drop filter, not the managed agent. pass_through after guest reboot; droploop and filter did not survive reboot; probe 10.62 ms. watchdog scheduled task state after clear/pass-through: absent (the agent's pass-through path removed the watchdog once the state file reported not installed). W11 removal: Remove-VM exit=0, post-removal lookup=absent; no guest state retained. No bearer credentials or customer traffic were recorded.

Transcript: docs/validation/transcripts/h04-windivert-host-proof.txt.
Evidence: docs/validation/capability-plan/h04-windivert-host-proof-evidence.json.
