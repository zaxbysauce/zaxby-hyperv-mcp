# WinDivert guest host proof (issue #105 AC6)

Status: **executed**. The physical guest leg ran on a real disposable Windows 11
guest (W11) on the Tower Hyper-V host, driven through the real production path
(build_service -> WinDivertBackend -> WinDivertAgentClient -> _GuestTransport ->
PowerShell Direct -> in-guest netfault_agent.ps1 -> WinDivert 2.2.0 loopback-TCP
drop fixture). No efficacy claim beyond the captured measurements is made.

Recorded host: Tower, Windows, Hyper-V host; guest W11 reached over PowerShell Direct.

Recorded guest: W11 (Windows 11 disposable guest), in-guest netfault_agent.ps1 v2.2.0 over PowerShell Direct.

Recorded topology: guest-scoped windivert path windivert:guest:dc068ebb-69fa-4771-87be-40a6c2079e09; guest-internal synthetic TCP echo 127.0.0.1:17001 behind a real WinDivert 2.2.0 loopback-TCP drop filter.

Recorded fixture: in-guest netfault_agent.ps1 + WinDivert 2.2.0 loopback-TCP drop fixture (filter 'tcp.DstPort == 17001 or tcp.SrcPort == 17001'), signed-manifest gated.

Measured result: baseline 10.93 ms -> degraded 1510.17 ms -> recovery 6.02 ms; the bounded loopback-TCP drop degraded the guest-internal path and clear restored it; the isolated recovery probe confirmed the production clear alone restored the path. The degraded mean reflects the live drop filter installed by the applied template, measured as connect timeouts, not a slow round trip.

Cleanup readback: pass_through after a concrete managed guest agent loss event: the agent's state file and installed filter component were terminated while the 600s bounded lease was still far from expiry, so recovery was caused by the loss, not ordinary expiry; probe 6.67 ms (pre-loss 1510.49 ms with 7 connect timeouts); watchdog task present before (Ready), absent after. pass_through after guest reboot of a production-managed live fault (pre-reboot probe 1514.63 ms, apply state=applied); the reboot tore down the managed drop filter and droploop, so the path is pass-through; probe 10.29 ms. watchdog scheduled task cleanup: present before the agent-loss event (Ready), absent after the guest lease watchdog observed the orphaned state and removed itself in the agent-loss leg; still absent here, with no manual unregister in the agent-loss leg. W11 removal with a live production-managed fault present (apply state=applied, generation=4): Remove-VM exit=0, post-removal lookup=absent; the managed fault's guest-side state was inside the removed guest, so removal cleans it up and no running guest fault remains; the disposable guest VHDX is the only retained artifact. No bearer credentials or customer traffic were recorded.

Transcript: docs/validation/transcripts/h04-windivert-host-proof.txt.
Evidence: docs/validation/capability-plan/h04-windivert-host-proof-evidence.json.
