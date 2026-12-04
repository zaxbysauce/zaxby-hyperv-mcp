# Native bandwidth host proof (issue #102 AC7)

Status: **not executed**. The host-only acceptance leg requires an approved disposable
guest VM with a configured native bandwidth backend and an application actually routed
through it. No such lab was available in this implementation run. No efficacy claim is
made; the frozen acceptance checks validate the bounded control contract only.

The required future run should record the disposable host and guest versions, the adapter
under test, the applied direction and the measured throughput tolerance against the
baseline, the state after a watchdog restart, and the baseline read-back, without recording
bearer credentials or customer traffic.
