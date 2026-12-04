# WinDivert guest host proof (issue #105 AC6)

Status: **not executed**. The host-only acceptance leg requires an approved disposable
Windows guest with the signed WinDivert package, the named template approved, and the guest
attested. No such lab was available in this implementation run. No efficacy claim is made;
the frozen acceptance checks validate the bounded control contract only.

The required future run should record the signed package's provenance and version, the
endpoint-security compatibility observed, the bounded template effect, the pass-through after
agent loss and after a guest reboot, the watchdog cleanup, and the VM-removal cleanup, without
recording bearer credentials or customer traffic.
