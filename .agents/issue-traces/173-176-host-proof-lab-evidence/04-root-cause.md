# Root cause — 173-176 host proof lab evidence

## The defect class

Issues #173, #174, #175 and #176 are four deferrment-authority issues. Each
discharges exactly one NON-EXECUTABLE(HOST_ONLY) acceptance criterion of the
collated #102-#105 network-fault bundle (merged as PR #177):

- #173 = #104 AC5 — Toxiproxy backend host proof (h03)
- #174 = #102 AC7 — native Hyper-V bandwidth backend host proof (h01)
- #175 = #103 AC6 — netem router backend host proof (h02)
- #176 = #105 AC6 — WinDivert guest backend host proof (h04)

## Root cause

The production capability exists and is wired: `NetworkFaultService` with
`NativeBandwidthBackend`, `NetemBackend`, `ToxiproxyBackend` and
`WinDivertBackend`, built by `build_service`, exposed through the
`hyperv_network_fault_apply/status/clear` MCP tools, gated by
`destructive.network_fault` + `require_confirm` (and `destructive.elevated_exec`
for h04), with the `hyperv-mcp-network-watchdog` as the independent expiry
supervisor.

What is missing is not code but CAPTURED EXTERNAL EVIDENCE. Each of the four
HOST_ONLY criteria requires a real host lab run — a disposable VM/router/proxy
and a synthetic fixture — that no implementation run could perform. The four
proof documents therefore read `Status: **not executed**` and the four evidence
JSONs read `"status": "not_executed"` with `"claims": []`. The frozen control
contract tests (tests/unit/test_h01..h04) prove the bounded seam behaviour but
cannot prove the host effect, because they fake the seam.

So the root cause is: **the four deferrment issues remain open because their
named substitute evidence was never captured.** The code path is present; the
external state that closes each HOST_ONLY criterion is absent.

## Why this is not a code defect

No production code defect is demonstrated by the placeholders. Equally, the
unexecuted proofs cannot yet prove that no defect exists in the host path. The
closure is therefore evidence capture, not a code change — unless a proof run
discovers a real defect, which must then block the `executed` marker and be
filed and dispositioned separately.

## Closure mechanism

Per CONTRIBUTING.md#L86, a NON-EXECUTABLE(HOST_ONLY) criterion may be closed by
named substitute evidence: a captured external state. The closure artifact is
the pair (proof doc, evidence JSON) per issue, bound by the executable validator
`tests/unit/test_host_proof_evidence.py`. The validator is RED while the
placeholders stand and GREEN only when each of the four proofs has run and left
a complete, attributed, numerically coherent, secret-free record.