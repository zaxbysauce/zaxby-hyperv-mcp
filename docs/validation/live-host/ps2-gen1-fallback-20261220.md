# Live validation — Gen1 console PS/2 fallback (issue #79)

Record type: live host transcript summary with the complete raw output
committed beside it as
[`ps2-gen1-fallback-20261220.raw.log`](ps2-gen1-fallback-20261220.raw.log)
(SHA256 `ffa7238136c5dbab23b45c4ce5a7a4f1866198e9980a5d77e5a760c52403d533`).
Run on 2026-12-20 against code commit
`71287e9b41fb705146e6df67e59624bc3f91fa8b` on Windows 11 Enterprise
10.0.26300 (Hyper-V), using the PowerShell console transport. The raw log is
authoritative; the bullets below summarize it. Later PR-feedback commits refine
refusal wording and add the sequence PS/2 preflight; they do not change the
device selection observed in this run.

## Lab

A disposable Generation 1 VM (`it79-guestfix-044d7515`) was minted under
`D:\AgentTemp\swarm-bb2b87fe-20261220\gen1lab` with 1 GiB RAM, a fresh 8 GiB
dynamic VHDX, and the public TinyCorePure64-current ISO (33,554,432 bytes,
MD5 `11e9b4ce52825d9d221515e90e5ac1c3`, verified against the 15.0 listing).
The ISO boot menu was edited with `TAB` to append:

```text
module_blacklist=hid_hyperv,hid-hyperv,hv_vmbus modprobe.blacklist=hid_hyperv,hv_vmbus
```

TinyCore booted successfully with its PS/2 mouse driver active. The guest
therefore did not support the Hyper-V synthetic mouse while exposing a
usable PS/2 mouse — the issue #79 trigger state without a guestless blank
VM (a guestless blank Gen1 VM on this build returns `32768` for both device
methods, so it cannot provide positive PS/2 input evidence).

Device probe before the operations:

```text
DEVICE_STATE=SYN=3 PS2=2
```

## Service results

`get_display_info` reported `mouse_enabled=3`, `mouse_ps2_present=true`,
`mouse_present=true`, and a 1024x768 head. Every fixed operation below
dispatched through the selected PS/2 device with one PowerShell spawn per
call (`timings.spawn_ms` length 1):

- `mouse_button(down)` -> `ok=true`, `mouse_device=ps2`,
  `mouse_fallback_reason=synthetic_disabled`, `synthetic_return_value=null`.
- `mouse_button(up)` -> same successful PS/2 disclosure.
- `scroll(1)` -> same successful PS/2 disclosure.
- `click()` at the current position -> same successful PS/2 disclosure.
- `run_sequence([mouse_button down, mouse_button up, scroll, click])` ->
  `ok=true`, all four steps `ok=true`, one spawn, and the same top-level PS/2
  disclosure fields.
- `mouse_move(10,10)` -> `ConsoleError` naming `no synthetic mouse device
  associated with the VM`; no PS/2 positioning was attempted.
- `click(10,10)` -> the same structured positional refusal.
- `run_sequence([mouse_button down, mouse_move])` -> the same structured
  refusal before any step; no PS/2 positioning was attempted.

The later PR-feedback wording change makes the state-3 positional refusal read
`no synthetic mouse device usable by this guest`; the raw log preserves the
pre-feedback text from this run.

These are method-schema-validated live `Invoke-CimMethod` calls, not stubs.
The out-of-range scroll guard and unknown-`EnabledState` fail-closed cases
are covered by the frozen in-process PowerShell checks C5/C6 and the separate
`test_79_ps2_feedback_checks.py` suite because they do not require a guest
mutation.

## Raw transcript and check provenance

The complete stdout/stderr transcript, including every result object and error
observation, is committed as
[`ps2-gen1-fallback-20261220.raw.log`](ps2-gen1-fallback-20261220.raw.log).
The summary bullets above are derived from that file; the raw log is the
auditable record.

The frozen C1-C8 acceptance checks in
`tests/unit/test_79_ps2_fallback_checks.py` were authored before production
edits by the orchestrating session (the independent check-author lane did not
return a file in time). The checkpoint manifest retains the original red blob
`d09f8eb8` and records the `CHECK_WRONG` amendments to the current blob
`76db4499`; the original anchor receipt remains published on issue #79. This
provenance is disclosed rather than presented as independent authorship.

## Cleanup

```text
CLEANUP={"errors": [], "ok": true, "vhd_gone": true, "vm_gone": true}
```

Host VM count before and after: 11 -> 11. No `it79-*` VM or lab VHDX/state
file remains. The pre-existing VMs were not modified.
