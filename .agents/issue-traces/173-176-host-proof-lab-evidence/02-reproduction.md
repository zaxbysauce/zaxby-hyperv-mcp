# Reproduction — 173-176-host-proof-lab-evidence

## Commands Tried

```text
$ gh issue view 173 174 175 176 --repo zaxbysauce/zaxby-hyperv-mcp
$ grep -n "Status" docs/validation/h0{1,2,3,4}-*-host-proof.md
docs/validation/h01-native-bandwidth-host-proof.md:Status: **not executed**
docs/validation/h02-netem-router-host-proof.md:Status: **not executed**
docs/validation/h03-toxiproxy-host-proof.md:Status: **not executed**
docs/validation/h04-windivert-host-proof.md:Status: **not executed**
$ grep -n "status\|claims" docs/validation/capability-plan/h0*-evidence.json
... "status": "not_executed", ... "claims": []   (all four)
$ C:/Python311/python.exe -m pytest tests/unit/test_host_proof_evidence.py -q
14 failed, 2 passed
```

## Reproduction Verdict

REPRODUCED. The four host proofs are unexecuted and the four evidence JSONs
carry `"status": "not_executed"` with empty `claims`. The frozen validator
tests/unit/test_host_proof_evidence.py reproduces the absence: at base its four
per-issue doc checks, four per-issue JSON checks, four transcript-bind checks,
the secrets scan, and the capability census fail (14 failures); two structural
checks pass. The capability is complete and wired; the missing artifact
is the captured external state each NON-EXECUTABLE(HOST_ONLY) AC requires.

- Exit code: 1

## Root cause

Not a code defect. The network-fault capability (#102-#105, PR #177) is
complete and wired, but its four host-only ACs were deferred because no
disposable lab existed during the implementation run. The root cause of the
open issues is the absence of that captured external state, now resolvable on
the Tower Hyper-V host.

## Lab availability (verified)

- Tower is a Hyper-V host; 11 Gen-2 VMs present, one running ("Deployment
  Test", another session's active work — not touched).
- Docker 29.10.2 available (for Toxiproxy and the netem router control plane).
- Default Switch (Internal) + External switch present for guest networking.

## Acceptance checks

The four host-only ACs are NON-EXECUTABLE(HOST_ONLY); their substitute evidence
is the captured external state (updated proof doc + evidence JSON per issue).
The executable binding is one frozen validator over all eight artifacts. It is
DISCRIMINATING: RED at base (all four docs `not executed`, all four JSONs
`not_executed` with empty claims, four transcript-bind checks, the secrets scan,
and the capability census -> 14 failing assertions), GREEN after the four
host proofs run and the artifacts are updated. It does not re-run the lab.

| AC | class | check | argv | expect | pre-fix | post-fix | notes |
|---|---|---|---|---|---|---|---|
| AC1 | DISCRIMINATING | C1 | C:/Python311/python.exe -m pytest tests/unit/test_host_proof_evidence.py -q | FAILED tests/unit/test_host_proof_evidence.py | RED | GREEN | Covers #174/#102 AC7, #175/#103 AC6, #173/#104 AC5, #176/#105 AC6 plus the shared secrets scan. |

## Red checkpoint

Frozen at base `e037767b70f909fb182b9a68c1d64f8e9ab18c09` before any fix code
existed. Check C1 (DISCRIMINATING) is RED at base: the base leg exits 1 with
14 `FAILED tests/unit/test_host_proof_evidence.py` assertions (log
repro/C1.base.log). The checkpoint manifest is
repro/checkpoint.manifest (v2, one CHECKPOINT row + nine reasoned AMEND rows
for C1: the validator was strengthened from marker-only to a per-issue schema,
the argv was moved to the repo venv interpreter, and a cluster census was added;
the effective C1 blob is the latest AMEND, `37b2e09f04e8b84129e444ee8d9b7ed3b7494c13`);
the acceptance table above is its semantic source.

checkpoint-tree-id: 9ebba705ea014cc88720ea0d9f919eb946ea297a

issue-tracer-checkpoint-v1 slug=173-176-host-proof-lab-evidence manifest=ea4d0ce1b8883a2a4ac55061151ae5c62f197f4c semantics=1887806ff3dd80e0e221689ab9661ab48a4e24ae tree=9ebba705ea014cc88720ea0d9f919eb946ea297a