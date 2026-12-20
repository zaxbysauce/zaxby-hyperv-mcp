# Native bandwidth host proof (issue #102 AC7)

Status: **executed**. The host-only acceptance leg was run on the live Tower
Hyper-V guest VM through the real `NetworkFaultService` native
`native_hyperv_bandwidth` backend (`NativeBandwidthHost`), applying and clearing
a real hypervisor bandwidth QoS cap on the guest's network adapter. No efficacy
claim beyond the captured read-back is made.

Recorded host: Tower, Windows, Hyper-V host; guest VM
`48c98eb7-9b41-4809-9eb2-be97798b33d7` ("Deployment Test 3"), Running.

Recorded guest: guest VM `48c98eb7-9b41-4809-9eb2-be97798b33d7`; the fault is
applied at the hypervisor to the guest's network adapter, not inside the guest.

Recorded topology: guest network adapter
`Microsoft:48C98EB7-9B41-4809-9EB2-BE97798B33D7\E4DCD516-247D-47F2-8639-793AF78E92E9`
on the Default Switch; native `Set-VMNetworkAdapter -MaximumBandwidth` /
`Get-VMNetworkAdapter` against the hypervisor.

Recorded fixture: `scripts/host-proof/run_host_proof.py` h01 mode driving the
`NetworkFaultService` native backend (`NativeBandwidthHost`); cap read-back via
`BandwidthSetting.MaximumBandwidth` (0 = unlimited). This Hyper-V build exposes
no top-level `Get-VMNetworkAdapter.MaximumBandwidth`, so the recorded QoS cap is
read from `BandwidthSetting.MaximumBandwidth`.

Measured result: baseline recorded MaximumBandwidth 0 bits/s (unlimited);
`Set-VMNetworkAdapter -MaximumBandwidth 10000000` applied through the service
(path `native_hyperv_bandwidth:vm:48c98eb7-...`, generation 3); degraded
read-back MaximumBandwidth 10000000 bits/s (10 Mbps cap) confirming the fault in
effect; a stale clear at generation 2 was refused (`NetworkFaultConflict`) with
the cap preserved; after `clear`, recovery read-back MaximumBandwidth 0 bits/s,
restoring the adapter to its baseline (unlimited) bandwidth.

Cleanup readback: the adapter was left at its baseline (MaximumBandwidth 0 =
unlimited). The production `NativeBandwidthHost.read_bandwidth` reads the
EFFECTIVE cap from `BandwidthSetting.MaximumBandwidth` (the value
`Set-VMNetworkAdapter -MaximumBandwidth` writes), so the service-level clear
observes the applied cap and resets it itself — the recovery above is the
service's own clear, with no harness compensation. No bearer credentials or
customer traffic were recorded.

Transcript: docs/validation/transcripts/h01-native-bandwidth-host-proof.txt.
Evidence: docs/validation/capability-plan/h01-native-bandwidth-host-proof-evidence.json.