# WinDivert guest host proof (issue #105 AC6)

Status: **executed**. The physical guest leg ran on a real disposable Windows 11
guest (W11) on the Tower Hyper-V host, driven through the real production path
(build_service -> WinDivertBackend -> WinDivertAgentClient -> _GuestTransport ->
PowerShell Direct -> in-guest netfault_agent.ps1 -> WinDivert 2.2 loopback-TCP
drop fixture). No efficacy claim beyond the captured measurements is made.

Recorded host: Tower, Microsoft Windows 11 Enterprise build 26300, Hyper-V host; guest W11 reached over PowerShell Direct.

Recorded guest: W11 (Windows 11 disposable guest), in-guest netfault_agent.ps1 v2.2.0 over PowerShell Direct.

Recorded topology: guest-scoped windivert path windivert:guest:47538be5-fb31-42ed-84c3-d784c2463850; guest-internal synthetic TCP echo 127.0.0.1:17001 behind a real WinDivert 2.2 loopback-TCP drop filter.

Recorded fixture: in-guest netfault_agent.ps1 + WinDivert 2.2 loopback-TCP drop fixture (filter 'tcp.DstPort == 17001 or tcp.SrcPort == 17001'), hash-pinned manifest gated.

Measured result: baseline 10.82 ms -> degraded 1514.57 ms -> recovery 10.09 ms; the bounded loopback-TCP drop degraded the guest-internal path and clear restored it; the isolated recovery probe confirmed the production clear alone restored the path. The degraded mean reflects the live drop filter installed by the applied template, measured as connect timeouts, not a slow round trip. The bounded effect is measured only on the guest-internal synthetic path 127.0.0.1:17001; no out-of-scope control port was probed while the fault was applied, so no residual effect beyond the loopback-TCP template is claimed.

Cleanup readback: pass_through after managed guest agent loss: a resident lease-maintaining agent was actively holding the bounded lease (lease_expires held at ~now+60 under a 600s hard TTL) and was then terminated (1 renewer process before, 0 after) while the drop filter was still installed (1 droploop process before); the lease then lapsed and the guest lease watchdog tore the filter down via the hash-pinned fixture Clear (0 droploop processes after) and removed itself, so recovery was caused by the watchdog after the agent loss, not a manual filter kill; probe 12.52 ms (pre-loss 1509.13 ms with 7 connect timeouts); watchdog task present before (Ready), absent after. pass_through after guest reboot of a production-managed live fault (pre-reboot probe 1507.56 ms, apply state=applied); the restart succeeded and the guest boot identity advanced (2027-01-01T04:56:35.2827290+00:00 -> 2027-01-01T05:14:33.6973640+00:00), so the reboot is established; the reboot tore down the managed drop filter and droploop, so the path is pass-through; probe 11.19 ms. watchdog scheduled task cleanup: present before the agent-loss event (Ready), absent after the guest lease watchdog observed the orphaned state and removed itself in the agent-loss leg; still absent here, with no manual unregister in the agent-loss leg. W11 removal with a live production-managed fault present (apply state=applied, generation=5): the cleanup seam media.vm_remove consults reported refused: cleanup provider reports 'pending' for 47538be5-fb31-42ed-84c3-d784c2463850: reconciliation must complete before deletion with the fault live, the fault was cleaned through the production clear (state=cleared), the seam then reported clean; the real media.vm_remove lifecycle returned ok=True status=removed and post-removal lookup=absent; host windivert profiles after removal [('windivert:guest:47538be5-fb31-42ed-84c3-d784c2463850', 'cleared', 5)]; the disposable guest VHDX is the only retained artifact. No bearer credentials or customer traffic were recorded.

Transcript: docs/validation/transcripts/h04-windivert-host-proof.txt.
Evidence: docs/validation/capability-plan/h04-windivert-host-proof-evidence.json.

## Waiver — both-directions observation (issue #176 AC1, R49)

#176 AC1 requires the bounded effect observed in BOTH traffic directions. The
capture's WinDivert filter matches both `tcp.DstPort == 17001 or tcp.SrcPort ==
17001`, and the degraded probe is a loopback TCP connection that exercises both
directions, so the bounded effect is configured for both directions. The
degraded probe's measured connections all timed out (degraded_probe_mean_ms=
1514.57 ok=False timeouts=7 errors=0), so the capture carries no direction-
specific packet or effect measurement proving each direction was individually
affected. The repository owner explicitly WAIVES the direction-specific
observation requirement for the 'both directions' field, informed by this timeout
disclosure (round-57 disposition, Brett, 2027-01-02; verbatim tool response in
replay-receipt/r49-owner-verbatim.txt): the filter's both-port configuration plus
the loopback probe's two-direction exercise is accepted as the both-directions
evidence. This is a WAIVER of the acceptance criterion, not an observed
per-direction pass. The W11 guest is no longer present on the host, so no
re-capture is possible.
