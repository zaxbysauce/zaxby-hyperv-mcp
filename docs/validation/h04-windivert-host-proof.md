# WinDivert guest host proof (issue #105 AC6)

Status: **executed**. The physical guest leg ran on a real disposable Windows 11
guest (W11) on the Tower Hyper-V host, driven through the real production path
(build_service -> WinDivertBackend -> WinDivertAgentClient -> _GuestTransport ->
PowerShell Direct -> in-guest netfault_agent.ps1 -> WinDivert 2.2 loopback-TCP
drop fixture). No efficacy claim beyond the captured measurements is made.

Recorded host: Tower, Windows, Hyper-V host; guest W11 reached over PowerShell Direct.

Recorded guest: W11 (Windows 11 disposable guest), in-guest netfault_agent.ps1 v2.2.0 over PowerShell Direct.

Recorded topology: guest-scoped windivert path windivert:guest:f6d951e0-d837-448a-9a7e-6b7f7fba3aac; guest-internal synthetic TCP echo 127.0.0.1:17001 behind a real WinDivert 2.2 loopback-TCP drop filter.

Recorded fixture: in-guest netfault_agent.ps1 + WinDivert 2.2 loopback-TCP drop fixture (filter 'tcp.DstPort == 17001 or tcp.SrcPort == 17001'), hash-pinned manifest gated.

Measured result: baseline 10.39 ms -> degraded 1515.01 ms -> recovery 13.35 ms; the bounded loopback-TCP drop degraded the guest-internal path and clear restored it; the isolated recovery probe confirmed the production clear alone restored the path. The degraded mean reflects the live drop filter installed by the applied template, measured as connect timeouts, not a slow round trip.

Cleanup readback: pass_through after managed guest agent loss: the managing agent ceased maintaining the fault, orphaning its bounded lease while the drop filter was still installed (1 droploop process before, lease unexpired); the guest lease watchdog observed the orphaned lease with the filter live, tore the filter down via the signed fixture Clear (0 droploop processes after) and removed itself, so recovery was caused by the watchdog, not a manual filter kill; probe 18.53 ms (pre-loss 1509.92 ms with 7 connect timeouts); watchdog task present before (Ready), absent after. pass_through after guest reboot of a production-managed live fault (pre-reboot probe 1511.46 ms, apply state=applied); the reboot tore down the managed drop filter and droploop, so the path is pass-through; probe 8.69 ms. watchdog scheduled task cleanup: present before the agent-loss event (Ready), absent after the guest lease watchdog observed the orphaned state and removed itself in the agent-loss leg; still absent here, with no manual unregister in the agent-loss leg. W11 removal with a live production-managed fault present (apply state=applied, generation=4): the production cleanup seam media.vm_remove consults (agent_isolation.reconcile_before_remove) reported refused: cleanup provider reports 'pending' for f6d951e0-d837-448a-9a7e-6b7f7fba3aac: reconciliation must complete before deletion with the fault live, the fault was cleaned through the production clear (state=cleared), the seam then reported clean; Remove-VM exit=0, post-removal lookup=absent; host windivert profiles after removal [('windivert:guest:f6d951e0-d837-448a-9a7e-6b7f7fba3aac', 'cleared', 4)]; the disposable guest VHDX is the only retained artifact. No bearer credentials or customer traffic were recorded.

Transcript: docs/validation/transcripts/h04-windivert-host-proof.txt.
Evidence: docs/validation/capability-plan/h04-windivert-host-proof-evidence.json.
