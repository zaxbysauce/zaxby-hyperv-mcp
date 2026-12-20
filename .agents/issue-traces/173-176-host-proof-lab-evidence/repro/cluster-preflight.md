# Cluster preflight — 173-176-host-proof-lab-evidence

recorded-at: 2026-12-19T17:06:00Z

## Consolidated trace for #173, #174, #175, #176

Four deferrment-authority issues, one cohesive evidence task: run the h0X
network-fault host proof on a disposable lab and capture the reviewable
external state that discharges the deferred NON-EXECUTABLE(HOST_ONLY)
acceptance criterion of the collated #102+#103+#104+#105 network-fault
bundle.

| issue | criterion | backend | proof doc | evidence json |
|---|---|---|---|---|
| #173 | #104 AC5 | Toxiproxy | docs/validation/h03-toxiproxy-host-proof.md | capability-plan/h03-...-evidence.json |
| #174 | #102 AC7 | native bandwidth | docs/validation/h01-native-bandwidth-host-proof.md | capability-plan/h01-...-evidence.json |
| #175 | #103 AC6 | netem router | docs/validation/h02-netem-router-host-proof.md | capability-plan/h02-...-evidence.json |
| #176 | #105 AC6 | WinDivert guest | docs/validation/h04-windivert-host-proof.md | capability-plan/h04-...-evidence.json |

## candidate #173

- claim: no competing claim on #173 at sweep time; claim token
  fb1398f3d74c0d85f259da03b9701db6 posted 2026-12-19T17:06Z in both the
  directive format and the trace bookkeeping format.
- open PR: no open PR references #173 or docs/validation/h03-toxiproxy-host-proof.md.

## candidate #174

- claim: no competing claim on #174 at sweep time; claim token
  fb1398f3d74c0d85f259da03b9701db6 posted 2026-12-19T17:06Z.
- open PR: no open PR references #174 or docs/validation/h01-native-bandwidth-host-proof.md.

## candidate #175

- claim: no competing claim on #175 at sweep time; claim token
  fb1398f3d74c0d85f259da03b9701db6 posted 2026-12-19T17:06Z.
- open PR: no open PR references #175 or docs/validation/h02-netem-router-host-proof.md.

## candidate #176

- claim: no competing claim on #176 at sweep time; claim token
  fb1398f3d74c0d85f259da03b9701db6 posted 2026-12-19T17:06Z.
- open PR: no open PR references #176 or docs/validation/h04-windivert-host-proof.md.

## Shared root task and cohesion

- Same capability bundle (`src/hyperv_mcp/networkfault.py`, four backends,
  guest agent `src/hyperv_mcp/guest/netfault_agent.ps1`).
- Same evidence shape: each proof doc flips `not executed` -> executed with
  the recorded fields; each evidence JSON flips `not_executed` -> executed
  with a non-empty `claims` array.
- Same lab: a disposable Hyper-V guest (and, for h02/h03, a router/proxy
  control endpoint) on the Tower Hyper-V host.
- Same verification: the frozen control-contract checks
  (tests/unit/test_h01..h04) already prove the bounded contract; the host
  proofs witness the real network effect those tests cannot.

## Non-overlapping file sets

Each issue owns its own proof doc + evidence JSON. No two issues edit the
same file. Shared code (networkfault.py, guest agent) is read-only for this
trace unless a proof reveals a real defect; any such defect is filed and
dispositioned, not silently folded in.

## Ordering and conflict

- Predecessors #157/#158/#159 closed; #102-#105 merged (PR #177). No open
  PR touches networkfault.py or the proof docs.
- The four proofs are independent; they may run in any order. h04 needs a
  Windows guest with signed WinDivert; h02/h03 need a router/proxy control
  endpoint; h01 needs a guest with a native bandwidth adapter.
- The running "Deployment Test" VM is another session's active work and is
  NOT touched. A disposable guest is booted from an Off VM.

## Branch and claim

- Branch: fix/173-176-host-proof-lab-evidence (from origin/main e037767b7).
- Claim token: fb1398f3d74c0d85f259da03b9701db6 (posted to all four issues,
  both the directive format and the trace bookkeeping format).