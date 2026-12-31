# WinDivert guest host proof (issue #105 AC6)

Status: **executed**. The physical guest leg ran on a real disposable Windows 11
guest (W11) on the Tower Hyper-V host, driven through the real production path
(build_service -> WinDivertBackend -> WinDivertAgentClient -> _GuestTransport ->
PowerShell Direct -> in-guest netfault_agent.ps1 -> WinDivert 2.2.0 loopback-TCP
drop fixture). No efficacy claim beyond the captured measurements is made.

Recorded host: Tower, Windows, Hyper-V host; guest W11 reached over PowerShell Direct.

Recorded guest: W11 (Windows 11 disposable guest), in-guest netfault_agent.ps1 v2.2.0 over PowerShell Direct.

Recorded topology: guest-scoped windivert path windivert:guest:7ff3d00d-9340-48e6-8e2a-d83f95f14c1a; guest-internal synthetic TCP echo 127.0.0.1:17001 behind a real WinDivert 2.2.0 loopback-TCP drop filter.

Recorded fixture: in-guest netfault_agent.ps1 + WinDivert 2.2.0 loopback-TCP drop fixture (filter 'tcp.DstPort == 17001 or tcp.SrcPort == 17001'), signed-manifest gated.

Measured result: baseline 14.18 ms -> degraded 1510.95 ms -> recovery 15.80 ms; the bounded loopback-TCP drop degraded the guest-internal path and clear restored it. The degraded mean reflects a live drop filter measured as connect timeouts, not a slow round trip; if the apply-path droploop is torn down with the elevated guest session before the path is measurably degraded, the degraded leg relaunches it before measuring.

Cleanup readback: pass_through after managed guest agent loss: the bounded lease lapsed with the agent no longer maintaining the fault, and the guest lease watchdog restored pass-through and removed itself; probe 11.25 ms (pre-loss 1513.03 ms with 7 connect timeouts); watchdog task present before (Ready), absent after. pass_through after guest reboot; the reboot tore down the drop filter and the droploop, so the path is pass-through; probe 12.79 ms. watchdog scheduled task cleanup: present before the lease lapse (Ready), absent after the guest lease watchdog restored pass-through in the agent-loss leg and removed itself; still absent here, with no manual unregister in the agent-loss leg. W11 removal: Remove-VM exit=0, post-removal lookup=absent; the guest-side fault was already pass-through before removal (the lease watchdog tore the filter down in the agent-loss leg), so no live fault is orphaned; the disposable guest VHDX is the only retained artifact. No bearer credentials or customer traffic were recorded.

Transcript: docs/validation/transcripts/h04-windivert-host-proof.txt.
Evidence: docs/validation/capability-plan/h04-windivert-host-proof-evidence.json.
