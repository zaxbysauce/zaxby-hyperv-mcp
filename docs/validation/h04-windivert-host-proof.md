# WinDivert guest host proof (issue #105 AC6)

Status: **executed**. The physical guest leg ran on a real disposable Windows 11
guest (W11) on the Tower Hyper-V host, driven through the real production path
(build_service -> WinDivertBackend -> WinDivertAgentClient -> _GuestTransport ->
PowerShell Direct -> in-guest netfault_agent.ps1 -> WinDivert 2.2.0 loopback-TCP
drop fixture). No efficacy claim beyond the captured measurements is made.

Recorded host: Tower, Windows, Hyper-V host; guest W11 reached over PowerShell Direct.

Recorded guest: W11 (Windows 11 disposable guest), in-guest netfault_agent.ps1 v2.2.0 over PowerShell Direct.

Recorded topology: guest-scoped windivert path windivert:guest:913a4227-2c9f-4913-993d-eec8ad7beadd; guest-internal synthetic TCP echo 127.0.0.1:17001 behind a real WinDivert 2.2.0 loopback-TCP drop filter.

Recorded fixture: in-guest netfault_agent.ps1 + WinDivert 2.2.0 loopback-TCP drop fixture (filter 'tcp.DstPort == 17001 or tcp.SrcPort == 17001'), signed-manifest gated.

Measured result: baseline 11.47 ms -> degraded 1512.25 ms -> recovery 13.10 ms; the bounded loopback-TCP drop degraded the guest-internal path and clear restored it. The degraded leg relaunches the detached droploop when the apply-path droploop is torn down with the elevated guest session before the path is measurably degraded, so the degraded mean reflects a live drop filter.

Cleanup readback: the filter was removed and the path recovered to pass-through; pass-through also held after abrupt agent loss and after guest reboot. The watchdog scheduled task remains registered after clear (the agent removes it only once the state file reports not installed); the W11 guest was removed. No bearer credentials or customer traffic were recorded.

Transcript: docs/validation/transcripts/h04-windivert-host-proof.txt.
Evidence: docs/validation/capability-plan/h04-windivert-host-proof-evidence.json.
