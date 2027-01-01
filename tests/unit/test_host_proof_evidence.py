"""Host-proof evidence validator — issues #173 #174 #175 #176.

Each of the four NON-EXECUTABLE(HOST_ONLY) acceptance criteria of the collated
#102+#103+#104+#105 network-fault bundle is closed by NAMED SUBSTITUTE EVIDENCE
(CONTRIBUTING.md#L86): a captured external state. This validator is the
executable binding over that captured state. It does NOT re-run the lab (the lab
is not a CI resource); it asserts the captured evidence is present,
well-formed, numerically coherent, correctly attributed, and free of secrets.

RED at base: all four proof docs read ``Status: **not executed**`` and all four
evidence JSONs read ``"status": "not_executed"`` with ``"claims": []``.
GREEN only after the four host proofs run AND each artifact carries a complete,
attributed, secret-free record. A marker-only or fabricated record fails.

Per-issue checks (consolidated as C1 over four parameterized proof sets):
  #174 / #102 AC7  native bandwidth  (h01)
  #175 / #103 AC6  netem router      (h02)
  #173 / #104 AC5  Toxiproxy         (h03)
  #176 / #105 AC6  WinDivert guest   (h04)
  shared: no bearer credentials or token material in any artifact.

The per-issue assertion surface lives in ``_validate_doc`` / ``_validate_ev``.
The parameterized tests and the marker-only / fabricated-record guardrails both
call those same functions, so a guardrail cannot drift from the real check.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
_DOCS = _REPO / "docs" / "validation"
_EVIDENCE = _DOCS / "capability-plan"
_TRANSCRIPTS = _DOCS / "transcripts"

# (issue, criterion, doc stem, evidence stem)
_PROOFS = [
    (174, "issue #102 AC7", "h01-native-bandwidth-host-proof",
     "h01-native-bandwidth-host-proof-evidence"),
    (175, "issue #103 AC6", "h02-netem-router-host-proof",
     "h02-netem-router-host-proof-evidence"),
    (173, "issue #104 AC5", "h03-toxiproxy-host-proof",
     "h03-toxiproxy-host-proof-evidence"),
    (176, "issue #105 AC6", "h04-windivert-host-proof",
     "h04-windivert-host-proof-evidence"),
]

_EXECUTED = "Status: **executed**"
_NOT_EXECUTED = "not executed"
# Marker lines the executed proof doc must carry, each with a real value after
# the colon (a bare heading is not enough).
_REQUIRED_AXES = (
    "Recorded host:",
    "Recorded guest:",
    "Recorded topology:",
    "Recorded fixture:",
    "Measured result:",
    "Cleanup readback:",
)
# Evidence JSON fields every executed proof must carry, with a non-empty value.
_REQUIRED_EVIDENCE_STR = ("host", "topology", "fixture", "evidence_document")
# Numeric fields that must be present and coherent (degradation observed, then
# recovery toward baseline).
_REQUIRED_EVIDENCE_NUM = ("baseline_mean_ms", "degraded_mean_ms", "recovery_mean_ms")

# Credential material that must never appear in an artifact. PC-5: the scan is
# name-agnostic — a credential-profile password variable can be named anything
# valid (config._set_profile_secret accepts any _ENV_NAME_RE name), so the scan
# matches ANY upper-snake name carrying a credential keyword followed by an
# assignment, not just the legacy *_PASSWORD_ENV suffix. It also covers GitHub
# token shapes, Bearer assignments, the fixed backend/guest/host credential env
# vars, and JSON credential keys.
_SECRET_PAT = re.compile(
    r"(gho_[A-Za-z0-9]+|ghp_[A-Za-z0-9]+|github_pat_"
    r"|Bearer\s+[A-Za-z0-9._-]{8,}"
    r"|HYPERV_MCP_(?:TOXIPROXY|NETEM|NETFAULT|HTTP)_TOKEN=\S+"
    r"|HYPERV_GUEST(?:_VICTIM)?_PASSWORD=\S+"
    r"|HYPERV_HOST_PASSWORD=\S+"
    r"|\b[A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|PW|SECRET|TOKEN|CREDENTIAL|APIKEY|API_KEY)[A-Z0-9_]*\s*[:=]\s*[^\s,;\"']+"
    r"|\"(?:token|auth_token|password)\"\s*:\s*\"[^\"]+\""
    # R6: a committed PEM private-key block is credential material even though it
    # carries no token/assignment shape.
    r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)"
)


def _scan_secrets(text: str):
    """Return the first credential-material match in ``text``, or None."""
    return _SECRET_PAT.search(text)


# Per-issue semantic requirements beyond the generic schema. Each proof declares
# the unit of its numeric fields; the check proves the captured numbers are in
# that unit and that the degradation/recovery direction is real, so a record
# cannot pass by stuffing one unit's values into another unit's fields.
_PER_ISSUE = {
    174: {"unit": "bits/s", "integer": True},   # native bandwidth cap, bits/s
    175: {"unit": "ms", "integer": False},       # netem latency, ms
    173: {"unit": "ms", "integer": False},       # toxiproxy latency, ms
    176: {"unit": "ms", "integer": False},       # windivert latency, ms
}

# R5 (review round 1): each proof must carry its recovery/cleanup legs, not just
# the degradation. ``fields`` are evidence-JSON keys that must be present and
# truthy; ``transcript`` substrings must appear in the captured transcript so a
# record cannot pass by recording only the apply. h02 adds the production
# expiry leg; h04 adds the blocked physical-guest leg.
_REQUIRED_LEGS = {
    174: {"fields": ["stale_clear_refusal"],
          "transcript": ["stale_clear_refusal", "cleared"]},
    175: {"fields": ["stale_clear_refusal", "expiry_restored_path"],
          "transcript": ["stale_clear_refusal", "expiry", "cleared"]},
    173: {"fields": ["stale_clear_refusal"],
          "transcript": ["stale_clear_refusal", "cleared"]},
    176: {"fields": ["stale_clear_refusal", "physical_guest_leg"],
          "transcript": ["stale_clear_refusal", "cleared", "physical_guest_leg"]},
}

# R6 (#176): the physical guest leg must be a REAL attestation, and the full
# AC1 evidence field set must be present. #176 reopens #105 AC6 precisely
# because the earlier capture closed the criterion with a BLOCKED physical leg
# (``guest_apply_blocked=...``) and none of the guest-lifecycle fields. These
# fields are the seven AC1 evidence items minus the bounded effect (already
# carried by the numeric coherence check) and the generation handover (already
# carried by ``stale_clear_refusal``): signed-package provenance, endpoint
# compatibility, pass-through after agent loss, pass-through after guest
# reboot, watchdog cleanup and VM-removal cleanup. A blocked/placeholder leg or
# any missing field fails, so a partial capture cannot close #176 again.
_PHYSICAL_LEGS = {
    176: {
        "fields": ["windivert_package", "endpoint_security_compat",
                   "pass_through_after_agent_loss",
                   "pass_through_after_guest_reboot",
                   "watchdog_cleanup", "vm_removal_cleanup"],
        "transcript": ["windivert_package", "endpoint_security", "agent_loss",
                       "guest_reboot", "watchdog", "vm_removal"],
    },
}


def _doc(issue: int, stem: str) -> str:
    path = _DOCS / f"{stem}.md"
    assert path.exists(), f"{stem}.md missing"
    return path.read_text(encoding="utf-8")


def _evidence(issue: int, stem: str) -> dict:
    path = _EVIDENCE / f"{stem}.json"
    assert path.exists(), f"{stem}.json missing"
    return json.loads(path.read_text(encoding="utf-8"))


def _axis_value(text: str, axis: str) -> str:
    """Return the text following an axis marker, or '' when absent/empty."""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(axis):
            return stripped[len(axis):].strip()
    return ""


def _validate_doc(issue: int, doc_stem: str, ev_stem: str, text: str) -> None:
    """The real proof-doc surface: executed marker, real axes, attribution."""
    assert _EXECUTED in text, (
        f"#{issue}: {doc_stem}.md is not marked executed "
        f"(missing {_EXECUTED!r})")
    assert _NOT_EXECUTED not in text, (
        f"#{issue}: {doc_stem}.md still says 'not executed'")
    for axis in _REQUIRED_AXES:
        value = _axis_value(text, axis)
        assert value, f"#{issue}: {doc_stem}.md axis {axis!r} has no value"
        assert len(value) >= 12, (
            f"#{issue}: {doc_stem}.md axis {axis!r} value is too thin: {value!r}")
    # Attribution: the doc must name its evidence JSON.
    assert f"{ev_stem}.json" in text, (
        f"#{issue}: {doc_stem}.md does not attribute {ev_stem}.json")


def _validate_ev(issue: int, ev_stem: str, ev: dict, criterion: str) -> None:
    """The real evidence-JSON surface: schema, coherence, unit, claims, transcript."""
    assert ev.get("status") == "executed", (
        f"#{issue}: {ev_stem}.json status is {ev.get('status')!r}, not 'executed'")
    assert ev.get("criterion") == criterion, (
        f"#{issue}: {ev_stem}.json criterion is {ev.get('criterion')!r}, "
        f"expected {criterion!r}")
    for field in _REQUIRED_EVIDENCE_STR:
        value = ev.get(field)
        assert isinstance(value, str) and value.strip(), (
            f"#{issue}: {ev_stem}.json field {field!r} missing or empty")
    # Attribution back to the doc.
    assert ev.get("evidence_document", "").endswith(".md") and ev_stem.split("-evidence")[0] in ev.get("evidence_document", ""), (
        f"#{issue}: {ev_stem}.json evidence_document does not name {ev_stem}.md")
    # Generation handover: the record must carry the profile generation.
    gen = ev.get("generation")
    assert isinstance(gen, int) and gen >= 1, (
        f"#{issue}: {ev_stem}.json generation must be a positive int, got {gen!r}")
    # Numeric coherence: degradation observed, then recovery toward baseline.
    nums = {}
    for field in _REQUIRED_EVIDENCE_NUM:
        value = ev.get(field)
        assert isinstance(value, (int, float)) and not isinstance(value, bool), (
            f"#{issue}: {ev_stem}.json field {field!r} must be numeric, got {value!r}")
        nums[field] = float(value)
    # Direction-agnostic coherence: the fault changed the measurement, and
    # recovery moved back toward baseline. Works for latency (degraded above
    # baseline) and bandwidth/throughput (degraded below baseline).
    assert nums["degraded_mean_ms"] != nums["baseline_mean_ms"], (
        f"#{issue}: degraded {nums['degraded_mean_ms']} equals baseline "
        f"{nums['baseline_mean_ms']} — no effect observed")
    assert abs(nums["recovery_mean_ms"] - nums["baseline_mean_ms"]) < abs(
        nums["degraded_mean_ms"] - nums["baseline_mean_ms"]), (
        f"#{issue}: recovery {nums['recovery_mean_ms']} is not closer to "
        f"baseline {nums['baseline_mean_ms']} than degraded "
        f"{nums['degraded_mean_ms']} — path not restored")
    # Per-issue semantic check: the record must declare its measurement unit and
    # the numbers must be in that unit, so one unit's values cannot be stuffed
    # into another unit's fields to fake coherence.
    spec = _PER_ISSUE[issue]
    metric = ev.get("metric")
    assert isinstance(metric, str) and spec["unit"] in metric, (
        f"#{issue}: evidence must declare a 'metric' in {spec['unit']!r}, got {metric!r}")
    if spec["integer"]:
        for field in _REQUIRED_EVIDENCE_NUM:
            raw = ev.get(field)
            assert isinstance(raw, int) and not isinstance(raw, bool), (
                f"#{issue}: {field} must be an integer number of {spec['unit']!r}, "
                f"got {raw!r}")
    # The transcript must actually record the degradation observation.
    tr_blob = " ".join(str(t) for t in ev.get("transcript", [])).lower()
    assert "degrad" in tr_blob, (
        f"#{issue}: transcript does not record a degradation observation")
    # Claims: non-empty, each fact+observed, covering degradation and recovery.
    claims = ev.get("claims")
    assert isinstance(claims, list) and claims, (
        f"#{issue}: {ev_stem}.json claims must be a non-empty list")
    blob = " ".join(
        f"{c.get('fact', '')} {c.get('observed', '')}" for c in claims).lower()
    for i, claim in enumerate(claims):
        assert isinstance(claim, dict), f"#{issue}: claim {i} is not an object"
        assert claim.get("fact"), f"#{issue}: claim {i} has no 'fact'"
        assert claim.get("observed"), f"#{issue}: claim {i} has no 'observed'"
    assert "degrad" in blob, f"#{issue}: no claim records degradation"
    assert ("recover" in blob or "clear" in blob or "restored" in blob), (
        f"#{issue}: no claim records recovery/clear")
    # Transcript: the captured command output must be present.
    transcript = ev.get("transcript")
    assert isinstance(transcript, list) and transcript, (
        f"#{issue}: {ev_stem}.json transcript must be a non-empty list")
    # R5: required recovery/cleanup/expiry/guest-block legs. The record must
    # carry the per-issue leg fields and the transcript must record them, so a
    # record that only shows the apply cannot pass.
    legs = _REQUIRED_LEGS[issue]
    for field in legs["fields"]:
        assert field in ev and ev[field] not in (None, "", False), (
            f"#{issue}: {ev_stem}.json is missing recovery/cleanup leg field {field!r}")
    leg_blob = tr_blob + " " + blob
    for sub in legs["transcript"]:
        assert sub.lower() in leg_blob, (
            f"#{issue}: transcript/claims do not record the {sub!r} leg")
    # R6 (#176): the physical guest leg must be a real attestation (not a
    # blocked/placeholder string), and the full AC1 field set must be present
    # and recorded, so a partial capture cannot close the criterion.
    phys = _PHYSICAL_LEGS.get(issue)
    if phys:
        leg = ev.get("physical_guest_leg")
        assert isinstance(leg, str) and leg.strip(), (
            f"#{issue}: {ev_stem}.json physical_guest_leg is missing")
        assert "blocked" not in leg.lower() and "not_attempted" not in leg.lower(), (
            f"#{issue}: {ev_stem}.json physical_guest_leg is not a real "
            f"attestation: {leg!r}")
        # A real physical-leg attestation must assert a successful in-guest apply,
        # not merely the absence of a blocked marker, so a placeholder or a
        # stand-in record cannot close the criterion.
        assert any(k in leg.lower() for k in ("ok", "applied", "success")), (
            f"#{issue}: {ev_stem}.json physical_guest_leg does not assert a "
            f"successful guest apply: {leg!r}")
        for field in phys["fields"]:
            assert field in ev and ev[field] not in (None, "", False), (
                f"#{issue}: {ev_stem}.json is missing physical-leg field {field!r}")
        for sub in phys["transcript"]:
            assert sub.lower() in leg_blob, (
                f"#{issue}: transcript/claims do not record the {sub!r} leg")
    # R6/R7/R8/R9/R11 (#176): presence is not success. The package must carry a
    # valid signature on at least one component and an OBSERVED version; the
    # lifecycle legs must assert observed success, not a failed or unobserved leg;
    # and the VM-removal leg must be a real removal, not a retained guest. A
    # present-but-failed record fails here even though every field is non-empty.
    if issue == 176:
        pkg = ev.get("windivert_package")
        assert isinstance(pkg, dict) and pkg, (
            f"#{issue}: windivert_package must be a non-empty object")
        # R19: the signature fields must be CONSISTENT — the signed kernel driver must
        # be both flagged and Authenticode Valid. An OR would let sys_signature flip
        # to NotSigned while driver_signed stayed true.
        assert pkg.get("driver_signed") is True and str(pkg.get("sys_signature", "")) == "Valid", (
            f"#{issue}: windivert_package does not carry a consistent valid Authenticode "
            f"signature on the signed kernel driver (driver_signed={pkg.get('driver_signed')!r}, "
            f"sys_signature={pkg.get('sys_signature')!r})")
        assert str(pkg.get("version", "")).strip(), (
            f"#{issue}: windivert_package.version is empty")
        assert "observed" in str(pkg.get("version_source", "")).lower(), (
            f"#{issue}: windivert_package.version_source must mark the version as observed, "
            f"got {pkg.get('version_source')!r}")
        # R19: the provenance text and both component hashes must be present and the
        # hashes must be real SHA-256 digests, so deleting them is caught.
        assert str(pkg.get("provenance", "")).strip(), (
            f"#{issue}: windivert_package.provenance is empty")
        for h in ("dll_sha256", "sys_sha256"):
            hv = str(pkg.get(h, ""))
            assert len(hv) == 64 and all(c in "0123456789abcdef" for c in hv), (
                f"#{issue}: windivert_package.{h} is not a SHA-256 hex digest: {hv!r}")
        # R21: the structured component hashes must match the hashes recorded in the
        # bound transcript, so a valid-but-different digest cannot contradict the record.
        import re as _re21
        tr = "\n".join(str(ln) for ln in ev.get("transcript", []))
        for h in ("dll_sha256", "sys_sha256"):
            m = _re21.search(h + r"=([0-9a-f]{64})", tr)
            assert m and m.group(1) == str(pkg.get(h, "")), (
                f"#{issue}: windivert_package.{h} does not match the bound transcript hash")
        # R23: the guest-side service-binding hashes must ALSO match the structured
        # package hashes. The package line precedes the binding line, so a
        # first-occurrence search would miss a changed guest-binding hash; bind each
        # named guest-binding hash to the same component value.
        for struct_field, bind_key in (("sys_sha256", "guest_sys_sha256"),
                                       ("dll_sha256", "guest_dll_sha256")):
            sv = str(pkg.get(struct_field, ""))
            ms = _re21.findall(bind_key + r"=([0-9a-f]{64})", tr)
            assert ms and all(m == sv for m in ms), (
                f"#{issue}: windivert_package.{struct_field} does not match every "
                f"{bind_key} occurrence in the bound transcript")
        for field in ("pass_through_after_agent_loss", "pass_through_after_guest_reboot"):
            val = str(ev.get(field, "")).lower()
            assert "pass_through after" in val, (
                f"#{issue}: {field} does not assert a pass-through outcome: {ev.get(field)!r}")
            assert not any(bad in val for bad in ("unknown", "failed", "not observed",
                                                  "could not", "did not recover")), (
                f"#{issue}: {field} reports a failed/unobserved leg: {ev.get(field)!r}")
        # R15/R19: the reboot leg must establish the reboot via a boot-identity change
        # — two ISO-8601 boot timestamps that ADVANCE — not just the words "boot
        # identity" or a clean probe (a failed restart could still restore the path
        # via lease expiry).
        import re as _re
        rb = str(ev.get("pass_through_after_guest_reboot", ""))
        rb_ts = _re.findall(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", rb)
        assert len(rb_ts) >= 2 and rb_ts[1] > rb_ts[0], (
            f"#{issue}: pass_through_after_guest_reboot does not carry two advancing boot "
            f"identities: {rb!r}")
        # Watchdog cleanup must be a real before/after: a present-before state and
        # an absent-after outcome. A bare "absent" that describes a failed or never
        # present before-state must not pass, and a NEGATED before-state that still
        # contains the marker phrases ("not present before; absent after") must not
        # pass either (review R10).
        wd = str(ev.get("watchdog_cleanup", "")).lower()
        assert "present before" in wd and "absent after" in wd, (
            f"#{issue}: watchdog_cleanup is not a present-before/absent-after cleanup "
            f"observation: {ev.get('watchdog_cleanup')!r}")
        assert not any(neg in wd for neg in ("not present before", "no present before",
                                             "was not present", "were not present",
                                             "never present", "not present at")), (
            f"#{issue}: watchdog_cleanup before-state is negated, so it is not a real "
            f"present-before observation: {ev.get('watchdog_cleanup')!r}")
        vm = str(ev.get("vm_removal_cleanup", ""))
        assert "media.vm_remove" in vm and "status=removed" in vm and "absent" in vm.lower(), (
            f"#{issue}: vm_removal_cleanup is not a real production removal (retained or "
            f"failed): {ev.get('vm_removal_cleanup')!r}")
        # R17: a removal record that still contains the success markers but negates
        # the outcome ("... failed; status=removed not observed; VM not absent") must
        # not pass. Reject negated outcomes while allowing the legitimate seam
        # "refused" (the seam refusal with the live fault before the clear).
        assert not any(bad in vm.lower() for bad in ("failed", "not observed", "not absent",
                                                     "unobserved", "could not")), (
            f"#{issue}: vm_removal_cleanup negates the removal outcome: "
            f"{ev.get('vm_removal_cleanup')!r}")
        # R17: endpoint compatibility must be an OBSERVED success, not a bare truthy
        # string. "not observed" must not pass the truthiness check alone, and a
        # running driver service alone does not establish that endpoint protection was
        # observed — an observed, enabled product must be recorded.
        ep = str(ev.get("endpoint_security_compat", "")).lower()
        assert "status=running" in ep, (
            f"#{issue}: endpoint_security_compat does not record the WinDivert driver service "
            f"observed running: {ev.get('endpoint_security_compat')!r}")
        assert "realtime=true" in ep, (
            f"#{issue}: endpoint_security_compat records no observed ACTIVE endpoint product "
            f"(real-time protection must be observed enabled, not merely service-enabled or "
            f"listed): {ev.get('endpoint_security_compat')!r}")
        # R24: the active-protection observation must be concurrent with the active
        # driver and the applied bounded fault, not only before/after.
        assert "concurrent" in ep, (
            f"#{issue}: endpoint_security_compat does not record a concurrent observation "
            f"with the active driver and applied fault: "
            f"{ev.get('endpoint_security_compat')!r}")
        # R25/R26: bind the concurrent observation structurally. Parse EVERY field of
        # the transcript's endpoint_compat_concurrent line and require exactly one
        # token each for driver=Running, fault_filter=alive AND realtime=True, so the
        # values cannot come from different observations and a contradictory or extra
        # value of ANY field on the same line is rejected (a first-match search would
        # accept a line that appends driver=Stopped or fault_filter=absent).
        import re as _re25
        conc = [str(ln) for ln in ev.get("transcript", [])
                if "endpoint_compat_concurrent:" in str(ln)]
        assert conc, (
            f"#{issue}: no endpoint_compat_concurrent observation in the bound transcript")
        cl = conc[0]
        m_drv = _re25.findall(r"\bdriver=(\S+)", cl)
        m_ff = _re25.findall(r"\bfault_filter=(\S+)", cl)
        m_rt = _re25.findall(r"\brealtime=(\S+)", cl)
        assert len(m_drv) == 1 and m_drv[0] == "Running", (
            f"#{issue}: concurrent observation does not show exactly one driver token "
            f"equal to Running: {cl!r}")
        assert len(m_ff) == 1 and m_ff[0] == "alive", (
            f"#{issue}: concurrent observation does not show exactly one fault_filter "
            f"token equal to alive: {cl!r}")
        assert len(m_rt) == 1 and m_rt[0] == "True", (
            f"#{issue}: concurrent observation does not show exactly one real-time "
            f"protection token equal to True: {cl!r}")
        assert not any(bad in ep for bad in ("not observed", "unobserved", "unknown", "failed",
                                             "could not", "unavailable")), (
            f"#{issue}: endpoint_security_compat reports an unobserved/failed compatibility "
            f"check: {ev.get('endpoint_security_compat')!r}")
        # R28: the executed guest loop scripts must be bound to the reviewed source
        # bytes by hash. Each loop_script_binding line must show guest_sha256 equal to
        # source_sha256, and that source hash must equal the SHA-256 of the committed
        # (LF-normalised) repo source file, so the guest runs the reviewed bytes and the
        # CRLF working-tree checkout cannot mask a different script.
        import hashlib as _hl28
        tr28 = "\n".join(str(ln) for ln in ev.get("transcript", []))
        for name, rel in (("droploop.ps1", "scripts/host-proof/h04-droploop.ps1"),
                          ("echoloop.ps1", "scripts/host-proof/h04-echoloop.ps1")):
            # R29: count EVERY binding record for the script by its prefix (not just
            # fully-formed matches) and require exactly one, so a malformed or
            # contradictory second record cannot coexist with the valid one. Then
            # require exactly one valid guest and one valid source hash in that record.
            prefix = f"loop_script_binding: {name} "
            records = [ln for ln in tr28.splitlines() if ln.startswith(prefix)]
            assert len(records) == 1, (
                f"#{issue}: expected exactly one loop_script_binding record for "
                f"{name}, got {len(records)}")
            rec = records[0]
            # R30/R31: parse ALL guest/source hash FIELDS by key (not just valid 64-hex
            # matches), require exactly one of each, and validate each complete token
            # as exactly 64 lowercase hex. \S* (not \S+) so an appended EMPTY field
            # (guest_sha256=) is still counted and rejected, and an over-long or
            # malformed value cannot hide behind a valid match.
            gfields = re.findall(r"\bguest_sha256=(\S*)", rec)
            sfields = re.findall(r"\bsource_sha256=(\S*)", rec)
            assert len(gfields) == 1 and len(sfields) == 1, (
                f"#{issue}: {name} binding must carry exactly one guest and one source "
                f"hash field: {rec!r}")
            gh, sh = gfields[0], sfields[0]
            assert re.fullmatch(r"[0-9a-f]{64}", gh), (
                f"#{issue}: {name} guest hash is not 64 lowercase hex: {gh!r}")
            assert re.fullmatch(r"[0-9a-f]{64}", sh), (
                f"#{issue}: {name} source hash is not 64 lowercase hex: {sh!r}")
            assert gh == sh, (
                f"#{issue}: {name} guest hash != source hash: {gh} vs {sh}")
            src_bytes = (_REPO / rel).read_bytes().replace(b"\r\n", b"\n")
            assert _hl28.sha256(src_bytes).hexdigest() == sh, (
                f"#{issue}: {name} source hash does not match the committed repo source")
        # R33: the evidence must retain the observed host OS version/build, not just
        # "Windows". The host field must carry a build number.
        host = str(ev.get("host", ""))
        assert re.search(r"build \d+", host), (
            f"#{issue}: host field does not retain the observed host OS build: {host!r}")
        # R32: the stale clear must target a REAL prior generation from an actual
        # generation handover (a re-apply that advances the durable profile), not a
        # synthetic generation 0, and the newer effect must remain after the refusal.
        tr32 = "\n".join(str(ln) for ln in ev.get("transcript", []))
        m_hand = re.search(r"generation_handover: reapplied gen=(\d+) \(prior gen=(\d+)\)",
                           tr32)
        assert m_hand, (
            f"#{issue}: no generation_handover re-apply in the bound transcript")
        gen_new, gen_prior = int(m_hand.group(1)), int(m_hand.group(2))
        assert gen_new > gen_prior >= 1, (
            f"#{issue}: generation handover does not advance from a real prior "
            f"generation: gen={gen_new} prior={gen_prior}")
        m_stale = re.search(r"stale_clear_refusal: generation=(\d+) -> ([^;]+); "
                            r"newer_effect_after_stale=(\[[^\]]*\])", tr32)
        assert m_stale, (
            f"#{issue}: no stale_clear_refusal with a newer-effect readback in the "
            f"bound transcript")
        assert int(m_stale.group(1)) == gen_prior, (
            f"#{issue}: stale clear does not target the real prior generation: "
            f"{m_stale.group(1)} vs {gen_prior}")
        # R35: the stale clear must be refused by the SPECIFIC stale-generation
        # guard, not by any unrelated exception, and the newer effect must remain
        # APPLIED (not cleared or unknown) after the refusal. Match the exact
        # production refusal outcome and parse the readback as an exact applied
        # state, so an unrelated exception name that merely contains "Conflict"
        # or "Stale", or a non-applied state that merely contains "applied",
        # cannot pass.
        assert m_stale.group(2).strip() == "NetworkFaultConflict", (
            f"#{issue}: stale clear refusal is not the stale-generation conflict: "
            f"{m_stale.group(2)!r}")
        assert m_stale.group(3).strip() == "['applied']", (
            f"#{issue}: the newer effect after the stale clear is not exactly "
            f"applied: {m_stale.group(3)!r}")
        # R32: the stale clear must also reach the BACKEND CONTROL ENDPOINT (the
        # guest agent) and be refused THERE, with a guest-side probe confirming the
        # newer effect remains degraded.
        m_ep = re.search(r"endpoint_stale_clear_refusal: generation=(\d+) -> (.+)", tr32)
        assert m_ep, (
            f"#{issue}: no endpoint_stale_clear_refusal (guest control endpoint) in "
            f"the bound transcript")
        assert int(m_ep.group(1)) == gen_prior, (
            f"#{issue}: endpoint stale clear does not target the real prior "
            f"generation: {m_ep.group(1)} vs {gen_prior}")
        # R36: require the explicit guest-agent stale-generation refusal and reject
        # the generator's own error outcome, so an exception message that merely
        # contains "stale" (recorded as "error: ...") cannot pass as a refusal.
        assert m_ep.group(2).strip() == "refused: Stale generation", (
            f"#{issue}: the guest control endpoint did not return the explicit "
            f"stale-generation refusal: {m_ep.group(2)!r}")
        assert not m_ep.group(2).strip().startswith("error:"), (
            f"#{issue}: the guest control endpoint outcome is a generator error, "
            f"not a guest refusal: {m_ep.group(2)!r}")
        m_probe = re.search(r"newer_effect_after_stale_probe: .*still_degraded=(True|False)",
                            tr32)
        assert m_probe, (
            f"#{issue}: no guest-side newer-effect probe after the stale clear")
        assert m_probe.group(1) == "True", (
            f"#{issue}: the newer effect did not remain degraded after the stale "
            f"clear: still_degraded={m_probe.group(1)}")
        # R34: the capture must retain the actual invocation and the guest commands
        # executed, not just labeled results. Each guest command must be a faithful,
        # reversible record: an escaped JSON string that reconstructs the exact
        # command text, not a whitespace-flattened approximation.
        assert any(str(ln).startswith("invocation: ") for ln in ev.get("transcript", [])), (
            f"#{issue}: no capture invocation retained in the bound transcript")
        guest_cmd_lines = [str(ln) for ln in ev.get("transcript", [])
                           if str(ln).startswith("guest_cmd: ")]
        assert guest_cmd_lines, (
            f"#{issue}: no guest command retained in the bound transcript")
        for line in guest_cmd_lines:
            try:
                decoded = json.loads(line[len("guest_cmd: "):])
            except (ValueError, TypeError) as exc:
                raise AssertionError(
                    f"#{issue}: guest command is not a faithful JSON record: "
                    f"{line[:80]!r} ({exc})") from exc
            # R38: the decoded value must be a STRING. Valid JSON null, numbers,
            # arrays, and objects parse but do not reconstruct a command string.
            if not isinstance(decoded, str):
                raise AssertionError(
                    f"#{issue}: guest command is not a JSON string: "
                    f"{line[:80]!r}")
        # R11: the emitted claims must be consistent with the observed fallback
        # flags. A fallback that ran must be disclosed in the matching claim, so an
        # executed record cannot assert production attribution while a fallback ran.
        claim_blob = " ".join(
            f"{c.get('fact', '')} {c.get('observed', '')}" for c in ev.get("claims", [])).lower()
        if ev.get("clear_isolated") is False:
            assert "did not confirm" in claim_blob, (
                f"#{issue}: clear_isolated=False but no claim discloses the clear fallback")
        if ev.get("degraded_relaunched") is True:
            assert "relaunched" in claim_blob, (
                f"#{issue}: degraded_relaunched=True but no claim discloses the relaunch")


@pytest.mark.parametrize("issue,criterion,doc_stem,ev_stem", _PROOFS,
                         ids=[p[0] for p in _PROOFS])
def test_proof_doc_is_executed_with_required_axes(issue, criterion, doc_stem, ev_stem):
    _validate_doc(issue, doc_stem, ev_stem, _doc(issue, doc_stem))


@pytest.mark.parametrize("issue,criterion,doc_stem,ev_stem", _PROOFS,
                         ids=[p[0] for p in _PROOFS])
def test_evidence_json_is_executed_with_claims(issue, criterion, doc_stem, ev_stem):
    _validate_ev(issue, ev_stem, _evidence(issue, ev_stem), criterion)


@pytest.mark.parametrize("issue,criterion,doc_stem,ev_stem", _PROOFS,
                         ids=[p[0] for p in _PROOFS])
def test_external_transcript_binds_to_evidence(issue, criterion, doc_stem, ev_stem):
    """R5: the captured external transcript file must bind to the evidence JSON.

    The harness writes docs/validation/transcripts/<stem>.txt from the same
    ``transcript`` list it stores in the evidence JSON. This check reads the
    external file and requires every non-empty line to appear in the evidence
    transcript, so the two captured artifacts cannot drift apart or one be
    fabricated without the other.
    """
    tr_path = _TRANSCRIPTS / f"{doc_stem}.txt"
    assert tr_path.exists(), f"#{issue}: external transcript {doc_stem}.txt missing"
    external = [ln for ln in tr_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert external, f"#{issue}: external transcript {doc_stem}.txt is empty"
    ev = _evidence(issue, ev_stem)
    evidence_lines = [str(t) for t in ev.get("transcript", [])]
    ev_set = set(evidence_lines)
    ext_set = set(external)
    # R27: bind BOTH directions. Every external line must be in the evidence
    # transcript AND every evidence line must be in the external file, so neither
    # artifact can drop a line the other relies on (a one-way check would let the
    # external file omit the concurrent observation while the binding still passed).
    missing_in_json = [ln for ln in external if ln not in ev_set]
    assert not missing_in_json, (
        f"#{issue}: external transcript has {len(missing_in_json)} line(s) not in the "
        f"evidence transcript, e.g. {missing_in_json[0]!r}")
    missing_in_external = [ln for ln in evidence_lines if ln not in ext_set]
    assert not missing_in_external, (
        f"#{issue}: evidence transcript has {len(missing_in_external)} line(s) not in the "
        f"external transcript, e.g. {missing_in_external[0]!r}")
    # Preserve line order and duplicates so the two artifacts are the same record.
    assert external == evidence_lines, (
        f"#{issue}: external transcript and evidence transcript differ in order or "
        f"duplicates")


def test_no_bearer_credentials_in_any_artifact():
    for _issue, _crit, doc_stem, ev_stem in _PROOFS:
        paths = [_DOCS / f"{doc_stem}.md", _EVIDENCE / f"{ev_stem}.json"]
        tr = _TRANSCRIPTS / f"{doc_stem}.txt"
        assert tr.exists(), f"#{_issue}: captured transcript {doc_stem}.txt is missing"
        paths.append(tr)
        for path in paths:
            text = path.read_text(encoding="utf-8")
            hit = _scan_secrets(text)
            assert hit is None, (
                f"{path.name} carries credential material: {hit.group(0)!r}")


def test_credential_scan_catches_arbitrary_password_env_name():
    """PC-5: a credential-profile password env named WITHOUT the _PASSWORD_ENV
    suffix must still be caught, and a bare env-var name (no assignment) must
    not be flagged."""
    for sample in ("GUEST_PW=hunter2secret", "VICTIM_SECRET=abc123",
                   "MY_TOKEN=notaghpbutstillsecret", "HOST_PASSWD=p%40ss",
                   "-----BEGIN RSA PRIVATE KEY-----",
                   "-----BEGIN OPENSSH PRIVATE KEY-----",
                   "-----BEGIN EC PRIVATE KEY-----"):
        assert _scan_secrets(sample) is not None, f"scan missed {sample!r}"
    assert _scan_secrets("password_env: GUEST_PW") is None
    assert _scan_secrets("Recorded guest: Deployment Test 3") is None
    assert _scan_secrets("-----BEGIN CERTIFICATE-----") is None


def test_marker_only_record_is_rejected():
    """A record that flips the marker but carries no real observation must fail.

    PC-3/PC-9 guardrail: the validator cannot be satisfied by ``status:
    executed`` plus a heading. A marker-only doc and a claims-empty JSON are fed
    through the SAME ``_validate_doc`` / ``_validate_ev`` surface the parameterized
    tests use, so the guardrail cannot drift from the real check.
    """
    marker_doc = "\n".join(
        ["# marker-only", _EXECUTED] + [f"{a} x" for a in _REQUIRED_AXES])
    marker_ev = {
        "status": "executed", "criterion": "issue #102 AC7",
        "host": "h", "topology": "t", "fixture": "f",
        "evidence_document": "h01-native-bandwidth-host-proof.md",
        "generation": 1, "metric": "bits/s",
        "baseline_mean_ms": 0, "degraded_mean_ms": 0, "recovery_mean_ms": 0,
        "claims": [], "transcript": [],
    }
    # Real doc surface rejects the marker-only doc (thin axis values).
    with pytest.raises(AssertionError):
        _validate_doc(174, "h01-native-bandwidth-host-proof",
                      "h01-native-bandwidth-host-proof-evidence", marker_doc)
    # Real evidence surface rejects the marker-only record (no degradation, no
    # claims, empty transcript).
    with pytest.raises(AssertionError):
        _validate_ev(174, "h01-native-bandwidth-host-proof-evidence",
                     marker_ev, "issue #102 AC7")
    # A fabricated per-issue value in the wrong unit fails the unit/integer
    # check through the same surface.
    wrong_unit = dict(marker_ev, degraded_mean_ms=502.40, baseline_mean_ms=1.08,
                      recovery_mean_ms=1.31)
    with pytest.raises(AssertionError):
        _validate_ev(174, "h01-native-bandwidth-host-proof-evidence",
                     wrong_unit, "issue #102 AC7")


def test_176_semantic_guards_reject_present_but_failed_legs():
    """R6/R7/R8/R9/R11 guardrail: a #176 record whose fields are all present but
    whose observations FAILED must not pass. The real committed record is fed
    through the same surface and must pass; then each semantic guard is broken one
    field at a time and must raise. This proves the guards are real and not just
    presence checks."""
    stem = "h04-windivert-host-proof-evidence"
    ev = _evidence(176, stem)
    _validate_ev(176, stem, ev, "issue #105 AC6")  # baseline passes
    pkg = ev["windivert_package"]
    # Signature guard: no valid signature on any component fails on its own.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, windivert_package={
            **pkg, "driver_signed": False, "sys_signature": "NotSigned"}), "issue #105 AC6")
    # R19 signature-consistency guard: driver_signed true but sys_signature NotSigned
    # fails on its own (the OR would have accepted it).
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, windivert_package={
            **pkg, "driver_signed": True, "sys_signature": "NotSigned"}), "issue #105 AC6")
    # R19 provenance guard: an empty provenance fails on its own.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, windivert_package={
            **pkg, "provenance": ""}), "issue #105 AC6")
    # R19 hash guard: a non-SHA-256 component hash fails on its own.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, windivert_package={
            **pkg, "dll_sha256": "deadbeef"}), "issue #105 AC6")
    # R21: a valid-but-different component hash fails on its own (the transcript still
    # records the real hash, so the record would contradict itself).
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, windivert_package={
            **pkg, "sys_sha256": "0" * 64}), "issue #105 AC6")
    # R23: a guest-binding hash that contradicts the structured package hash fails on
    # its own, even though the package line and the structured hash are unchanged (a
    # first-occurrence search would have missed it).
    import re as _re23
    bad_tr = [_re23.sub(r"guest_sys_sha256=[0-9a-f]{64}",
                        "guest_sys_sha256=" + "0" * 64, str(ln)) for ln in ev["transcript"]]
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr), "issue #105 AC6")
    # Version guard: an empty version fails on its own.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, windivert_package={**pkg, "version": ""}),
                     "issue #105 AC6")
    # Version-source guard: an unlabelled/unobserved version source fails on its own.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, windivert_package={**pkg, "version_source": ""}),
                     "issue #105 AC6")
    # Lifecycle guards: a failed agent-loss leg and a failed reboot leg each fail.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, pass_through_after_agent_loss="agent-loss leg did not recover; unknown"),
            "issue #105 AC6")
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, pass_through_after_guest_reboot="guest reboot failed; not observed"),
            "issue #105 AC6")
    # R15: a reboot record with a clean probe but no boot-identity change fails on
    # its own (the pass-through/negation checks alone would accept it).
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, pass_through_after_guest_reboot="pass_through after guest reboot; probe clean"),
            "issue #105 AC6")
    # R19: a reboot record that says "boot identity" but carries no two advancing
    # timestamps fails on its own.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, pass_through_after_guest_reboot="pass_through after guest reboot; boot identity "
                                                "advanced (2026-01-01T00:00:00 -> 2026-01-01T00:00:00)"),
            "issue #105 AC6")
    # Watchdog guard: a before-state that was never present fails the before/after.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, watchdog_cleanup="watchdog task was absent before the test; cleanup failed"),
            "issue #105 AC6")
    # Watchdog guard: a NEGATED before-state that still contains both marker
    # phrases must fail on its own (review R10) — the before/after substring check
    # alone would accept it.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, watchdog_cleanup="watchdog task was not present before; absent after"),
            "issue #105 AC6")
    # VM-removal guard: a retained guest (no removal) fails.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, vm_removal_cleanup="W11 retained (--keep-vm); no removal claimed"),
            "issue #105 AC6")
    # R17: a removal record that keeps the success markers but negates the outcome
    # must fail on its own (the substring check alone would accept it).
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, vm_removal_cleanup="media.vm_remove failed; status=removed not observed; "
                                   "VM not absent"), "issue #105 AC6")
    # R17: an unobserved endpoint-compatibility record must fail on its own, and a
    # running driver service with no observed product must fail even though it keeps
    # the running marker.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, endpoint_security_compat="not observed"), "issue #105 AC6")
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, endpoint_security_compat="status=running; endpoint protection unavailable"),
            "issue #105 AC6")
    # R22: a listed but DISABLED endpoint product must fail even though it keeps the
    # running marker and a product name.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, endpoint_security_compat="status=running; av=[SomeAV] defender=True "
                                        "realtime=False amproduct=Off"),
            "issue #105 AC6")
    # R24: an active-protection record with no concurrent observation fails even
    # though it keeps the running marker and realtime=true.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, endpoint_security_compat="status=running; av=[Windows Defender] "
                                        "realtime=True"),
            "issue #105 AC6")
    # R25: a concurrent observation whose protection is false while a later
    # observation is true must fail, even though the field keeps the concurrent and
    # realtime markers (the whole-string substring checks would accept it).
    import re as _re25n
    bad_tr = []
    for ln in ev["transcript"]:
        s = str(ln)
        if "endpoint_compat_concurrent:" in s:
            s = _re25n.sub(r"realtime=True", "realtime=False", s)
        bad_tr.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr), "issue #105 AC6")
    # R25: a concurrent line with a false protection token AND a later true token on
    # the SAME line must fail (the single-token rule rejects the ambiguity).
    bad_tr2 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if "endpoint_compat_concurrent:" in s:
            s = _re25n.sub(r"realtime=True", "realtime=False", s) + " realtime=True"
        bad_tr2.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr2), "issue #105 AC6")
    # R26: a concurrent line that keeps driver=Running/fault_filter=alive but appends a
    # contradictory driver=Stopped must fail (the single-token rule rejects it).
    bad_tr3 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if "endpoint_compat_concurrent:" in s:
            s = s + " driver=Stopped"
        bad_tr3.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr3), "issue #105 AC6")
    # R26: a concurrent line that appends a contradictory fault_filter=absent must fail.
    bad_tr4 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if "endpoint_compat_concurrent:" in s:
            s = s + " fault_filter=absent"
        bad_tr4.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr4), "issue #105 AC6")
    # R28: a loop_script_binding whose guest hash differs from its source hash must
    # fail (the guest would not be running the reviewed bytes).
    import re as _re28
    bad_tr5 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if "loop_script_binding:" in s:
            s = _re28.sub(r"guest_sha256=[0-9a-f]{64}", "guest_sha256=" + "0" * 64, s)
        bad_tr5.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr5), "issue #105 AC6")
    # R29: a second, conflicting loop_script_binding for the same script must fail
    # (the exactly-one rule rejects the ambiguity even though the first line is valid).
    bad_tr6 = list(ev["transcript"]) + [
        "loop_script_binding: droploop.ps1 guest_sha256=" + "f" * 64 +
        " source_sha256=" + "f" * 64 + " guest_size=1 source_crlf_size=1"]
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr6), "issue #105 AC6")
    # R29: a MALFORMED second binding (invalid hashes) must fail — counting only
    # complete matches would have ignored it.
    bad_tr7 = list(ev["transcript"]) + [
        "loop_script_binding: droploop.ps1 guest_sha256=invalid source_sha256=invalid"]
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr7), "issue #105 AC6")
    # R29: a contradictory guest hash appended to the otherwise valid binding must
    # fail (the record then carries two guest hashes).
    bad_tr8 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("loop_script_binding: droploop.ps1 "):
            s = s + " guest_sha256=" + "e" * 64
        bad_tr8.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr8), "issue #105 AC6")
    # R30: a malformed guest hash field appended to the valid binding must fail (the
    # record then carries two guest hash fields, one invalid).
    bad_tr9 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("loop_script_binding: droploop.ps1 "):
            s = s + " guest_sha256=invalid"
        bad_tr9.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr9), "issue #105 AC6")
    # R30: an over-long (65-char) guest hash must fail the exactly-64-hex check.
    import re as _re30
    bad_tr10 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("loop_script_binding: droploop.ps1 "):
            s = _re30.sub(r"guest_sha256=[0-9a-f]{64}",
                          "guest_sha256=" + "a" * 65, s, count=1)
        bad_tr10.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr10), "issue #105 AC6")
    # R31: an appended EMPTY guest hash field must fail (the field count must include
    # empty values, not just non-empty ones).
    bad_tr11 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("loop_script_binding: droploop.ps1 "):
            s = s + " guest_sha256="
        bad_tr11.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr11), "issue #105 AC6")
    # R33: a host field without an observed build number must fail.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(
            ev, host="Tower (Windows, Hyper-V host); guest W11 over PowerShell Direct"),
            "issue #105 AC6")
    # R32: a stale clear targeting a synthetic generation 0 (no real handover) fails.
    import re as _re32
    bad_tr12 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("stale_clear_refusal:"):
            s = _re32.sub(r"generation=\d+", "generation=0", s, count=1)
        bad_tr12.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr12), "issue #105 AC6")
    # R32: a missing generation_handover re-apply fails.
    bad_tr13 = [ln for ln in ev["transcript"]
                if not str(ln).startswith("generation_handover:")]
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr13), "issue #105 AC6")
    # R32: a stale clear that was ACCEPTED (not refused) fails.
    bad_tr14 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("stale_clear_refusal:"):
            s = _re32.sub(r"-> [^;]+;", "-> accepted;", s, count=1)
        bad_tr14.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr14), "issue #105 AC6")
    # R32: a newer effect that did NOT remain after the stale clear fails.
    bad_tr15 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("stale_clear_refusal:"):
            s = _re32.sub(r"newer_effect_after_stale=\[[^\]]*\]",
                          "newer_effect_after_stale=[]", s, count=1)
        bad_tr15.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr15), "issue #105 AC6")
    # R35: a stale clear refused by an UNRELATED error (not the stale-generation
    # guard) fails.
    bad_tr16 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("stale_clear_refusal:"):
            s = _re32.sub(r"-> [^;]+;", "-> TimeoutError;", s, count=1)
        bad_tr16.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr16), "issue #105 AC6")
    # R35: a newer effect that is CLEARED (not applied) after the stale clear fails.
    bad_tr17 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("stale_clear_refusal:"):
            s = _re32.sub(r"newer_effect_after_stale=\[[^\]]*\]",
                          "newer_effect_after_stale=['cleared']", s, count=1)
        bad_tr17.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr17), "issue #105 AC6")
    # R35: an unrelated exception whose name merely CONTAINS "Conflict" (not the
    # exact NetworkFaultConflict) fails.
    bad_tr23 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("stale_clear_refusal:"):
            s = _re32.sub(r"-> [^;]+;", "-> ConflictError;", s, count=1)
        bad_tr23.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr23), "issue #105 AC6")
    # R35: a newer-effect state that merely CONTAINS "applied" (not exactly
    # 'applied') fails.
    bad_tr24 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("stale_clear_refusal:"):
            s = _re32.sub(r"newer_effect_after_stale=\[[^\]]*\]",
                          "newer_effect_after_stale=['not_applied']", s, count=1)
        bad_tr24.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr24), "issue #105 AC6")
    # R32: a missing guest control-endpoint stale-clear refusal fails.
    bad_tr18 = [ln for ln in ev["transcript"]
                if not str(ln).startswith("endpoint_stale_clear_refusal:")]
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr18), "issue #105 AC6")
    # R32: a guest control-endpoint stale clear that was ACCEPTED fails.
    bad_tr19 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("endpoint_stale_clear_refusal:"):
            s = _re32.sub(r"-> .+", "-> accepted", s, count=1)
        bad_tr19.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr19), "issue #105 AC6")
    # R36: an endpoint outcome that is the generator's own error (not a guest
    # refusal), even though it contains "stale", fails.
    bad_tr25 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("endpoint_stale_clear_refusal:"):
            s = _re32.sub(r"-> .+", "-> error: stale connection reset", s, count=1)
        bad_tr25.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr25), "issue #105 AC6")
    # R32: a guest-side probe showing the newer effect is NOT degraded fails.
    bad_tr20 = []
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("newer_effect_after_stale_probe:"):
            s = _re32.sub(r"still_degraded=True", "still_degraded=False", s, count=1)
        bad_tr20.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr20), "issue #105 AC6")
    # R34: a transcript with no capture invocation fails.
    bad_tr21 = [ln for ln in ev["transcript"]
                if not str(ln).startswith("invocation: ")]
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr21), "issue #105 AC6")
    # R34: a transcript with no guest commands fails.
    bad_tr22 = [ln for ln in ev["transcript"]
                if not str(ln).startswith("guest_cmd: ")]
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr22), "issue #105 AC6")
    # R34: a guest command that is not a faithful JSON record fails.
    bad_tr26 = []
    replaced = False
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("guest_cmd: ") and not replaced:
            s = "guest_cmd: flattened not json"
            replaced = True
        bad_tr26.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr26), "issue #105 AC6")
    # R38: a guest command that is valid JSON but NOT a string fails.
    bad_tr27 = []
    replaced = False
    for ln in ev["transcript"]:
        s = str(ln)
        if s.startswith("guest_cmd: ") and not replaced:
            s = "guest_cmd: 42"
            replaced = True
        bad_tr27.append(s)
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, transcript=bad_tr27), "issue #105 AC6")
    # R11 cross-check: clear_isolated=False with no fallback disclosure fails.
    with pytest.raises(AssertionError):
        _validate_ev(176, stem, dict(ev, clear_isolated=False), "issue #105 AC6")


def test_capability_plan_census_executed_and_sufficient():
    """PC-9: cluster census. Each of the four host proofs must be present on
    disk, marked executed, and sufficient (real axes, coherent numbers, claims,
    transcript). This catches an unexecuted record, an executed-but-insufficient
    record, and a doc/evidence execution-status mismatch. The two pre-existing
    non-cluster evidence records in the capability plan are out of scope."""
    for issue, criterion, doc_stem, ev_stem in _PROOFS:
        doc_path = _DOCS / f"{doc_stem}.md"
        ev_path = _EVIDENCE / f"{ev_stem}.json"
        tr_path = _TRANSCRIPTS / f"{doc_stem}.txt"
        assert doc_path.exists() and ev_path.exists() and tr_path.exists(), (
            f"#{issue}: census requires doc, evidence and transcript on disk")
        text = doc_path.read_text(encoding="utf-8")
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        # Executed, not unexecuted, and doc/evidence must agree.
        assert _EXECUTED in text and _NOT_EXECUTED not in text, (
            f"#{issue}: census found a non-executed proof doc")
        assert ev.get("status") == "executed", (
            f"#{issue}: census found a non-executed evidence record")
        assert (_EXECUTED in text) == (ev.get("status") == "executed"), (
            f"#{issue}: doc/evidence execution-status mismatch")
        # Sufficient, not marker-only — through the same real surface.
        _validate_doc(issue, doc_stem, ev_stem, text)
        _validate_ev(issue, ev_stem, ev, criterion)


def test_h04_invocation_redaction_covers_repeated_and_mixed_forms():
    """R41/R43: the capture invocation redaction must remove every supplied
    password value for every argument form, including repeated options that
    carry distinct values, before the invocation is logged or persisted."""
    import importlib.util
    gen_path = _REPO / "scripts" / "host-proof" / "h04_windivert_guest_proof.py"
    spec = importlib.util.spec_from_file_location("h04_windivert_guest_proof", gen_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    redact = mod.redact_invocation

    # Single whitespace form.
    assert redact(["prog", "--password", "Secret1", "--windivert-dir", "D:\\x"]) == \
        "prog --password *** --windivert-dir D:\\x"
    # Single equals form.
    assert redact(["prog", "--password=Secret1", "--windivert-dir", "D:\\x"]) == \
        "prog --password=*** --windivert-dir D:\\x"
    # Repeated options with distinct values (whitespace + equals mixed).
    assert redact(["prog", "--password", "Secret1", "--password=Secret2"]) == \
        "prog --password *** --password=***"
    # Repeated equals form with distinct values.
    assert redact(["prog", "--password=A1", "--password=B2", "--password=C3"]) == \
        "prog --password=*** --password=*** --password=***"
    # A password value that is also a substring of another argument is not
    # over-redacted (the scan is positional).
    assert redact(["prog", "--password", "ab", "--note", "xabx"]) == \
        "prog --password *** --note xabx"
    # No password option: invocation unchanged.
    assert redact(["prog", "--windivert-dir", "D:\\x"]) == "prog --windivert-dir D:\\x"
    # Trailing --password with no value is left intact (argparse would reject).
    assert redact(["prog", "--password"]) == "prog --password"


def test_h04_parser_rejects_abbreviated_password_options():
    """R44: the parser must reject abbreviated password options so the accepted
    spellings agree with redact_invocation (which redacts only the full
    --password / --password= forms)."""
    import importlib.util
    gen_path = _REPO / "scripts" / "host-proof" / "h04_windivert_guest_proof.py"
    spec = importlib.util.spec_from_file_location("h04_windivert_guest_proof", gen_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    ap = mod._build_parser()
    # Abbreviated forms are rejected (they would otherwise leak the value).
    with pytest.raises(SystemExit):
        ap.parse_args(["--pass", "Secret"])
    with pytest.raises(SystemExit):
        ap.parse_args(["--pass=Secret"])
    with pytest.raises(SystemExit):
        ap.parse_args(["--p", "Secret"])
    # Full forms are accepted.
    assert ap.parse_args(["--password", "Secret", "--windivert-dir", "D:\\x"]).password == "Secret"
    assert ap.parse_args(["--password=Secret", "--windivert-dir", "D:\\x"]).password == "Secret"


def test_h04_legacy_status_claims_executed_only_on_applied_leg():
    """M3/R40/R42-1: the legacy h04 CLI status conditional must claim executed only
    when the physical-guest leg applied (guest_apply=ok) AND the complete capture
    ran (capture_complete). A blocked leg, or a partial local measurement that
    omitted the physical lifecycle legs, must be blocked. Mutants: invert the
    condition, always return executed, or drop the capture_complete gate."""
    import importlib.util
    rhp_path = _REPO / "scripts" / "host-proof" / "run_host_proof.py"
    spec = importlib.util.spec_from_file_location("run_host_proof", rhp_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    status = mod._h04_legacy_status
    assert status("guest_apply=ok", True) == "executed"
    # R42-1: a successful apply alone is NOT enough; the capture must be complete.
    assert status("guest_apply=ok", False) == "blocked"
    assert status("blocked", True) == "blocked"
    assert status("guest_apply=error", True) == "blocked"
    assert status("", True) == "blocked"


def test_h04_capture_complete_rejects_base_partial_and_accepts_full():
    """R43-1: the legacy write guard must preserve only a COMPLETE physical h04
    capture. The base partial record (status=executed, blocked physical leg, no
    lifecycle legs) is rejected; a complete record (applied leg + all four
    lifecycle legs) is accepted. Mutants: a status-only guard would accept the
    base partial; a missing lifecycle leg must reject the full record."""
    import importlib.util
    rhp_path = _REPO / "scripts" / "host-proof" / "run_host_proof.py"
    spec = importlib.util.spec_from_file_location("run_host_proof", rhp_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    complete = mod._h04_capture_complete
    # The known base partial artifact: status=executed but a blocked physical leg
    # and no lifecycle legs. Must NOT be preserved as complete.
    base_partial = {"status": "executed",
                    "physical_guest_leg": "guest_apply_blocked=NetworkFaultDenied"}
    assert complete(base_partial) is False
    # A complete physical capture: applied leg + all four SUCCESSFUL lifecycle legs.
    full = {"status": "executed",
            "physical_guest_leg": "guest_apply over PowerShell Direct; filter applied in-guest",
            "pass_through_after_agent_loss": "pass_through after agent loss; probe clean",
            "pass_through_after_guest_reboot": "pass_through after reboot; boot identity advanced",
            "watchdog_cleanup": "watchdog task present before the test; absent after cleanup",
            "vm_removal_cleanup": "media.vm_remove status=removed; VM absent after removal"}
    assert complete(full) is True
    # Status-only / leg-only records are not complete.
    assert complete({"status": "executed", "physical_guest_leg": "applied"}) is False
    assert complete({"status": "executed", "physical_guest_leg": "guest_apply_blocked=X",
                     "pass_through_after_agent_loss": "a", "pass_through_after_guest_reboot": "b",
                     "watchdog_cleanup": "c", "vm_removal_cleanup": "d"}) is False
    # R44-1: present-but-FAILED lifecycle observations are not complete.
    failed = dict(full, vm_removal_cleanup="media.vm_remove failed; status=removed not observed; VM not absent")
    assert complete(failed) is False
    failed = dict(full, watchdog_cleanup="watchdog task was absent before the test; cleanup failed")
    assert complete(failed) is False
    # R44-1: both positive phrases present, but a failure marker after them.
    failed = dict(full, watchdog_cleanup="present before; absent after not observed; cleanup failed")
    assert complete(failed) is False
    # R46-1: negated after-state — "not absent after" contains "absent after" but
    # says the task remained present, so cleanup did not happen.
    failed = dict(full, watchdog_cleanup="present before; not absent after")
    assert complete(failed) is False
    failed = dict(full, pass_through_after_agent_loss="agent-loss leg did not recover; unknown")
    assert complete(failed) is False


def test_h04_emit_names_partial_run_does_not_touch_canonical():
    """R44-2: an incomplete physical run must write .partial names so it cannot
    replace the canonical package; a complete run writes the canonical names."""
    import importlib.util
    gen_path = _REPO / "scripts" / "host-proof" / "h04_windivert_guest_proof.py"
    spec = importlib.util.spec_from_file_location("h04_windivert_guest_proof", gen_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    names = mod._h04_emit_names
    canon = names(True)
    part = names(False)
    assert canon == ("h04-windivert-host-proof-evidence.json",
                     "h04-windivert-host-proof.txt", "h04-windivert-host-proof.md")
    assert part[0].endswith(".partial.json")
    assert part[1].endswith(".partial.txt")
    assert part[2].endswith(".partial.md")
    assert not (set(part) & set(canon))


def test_h04_emit_writes_refs_match_written_names(tmp_path):
    """R45-1: the emitted doc and evidence JSON must reference the names the run
    actually wrote. A complete run writes canonical names and its refs point to
    them; an incomplete run writes .partial names and its refs must point to the
    .partial names, never the canonical ones. Mutant: hardcoded canonical refs
    in the partial package."""
    import argparse
    import importlib.util
    import json as _json
    gen_path = _REPO / "scripts" / "host-proof" / "h04_windivert_guest_proof.py"
    spec = importlib.util.spec_from_file_location("h04_gen_emit_refs", gen_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    vals = {
        "capture_complete": True, "generation": 2, "host_name": "TOWER", "host_os": "win11",
        "version": "2.2.0", "path_key": "windivert:17001", "agent_version": "2.2.0",
        "version_source_label": "WinDivert64.sys", "driver_signed": True, "signer": "Bass",
        "dll_status": "AuthentiCode", "sys_status": "AuthentiCode",
        "dll_sha256": "a" * 64, "sys_sha256": "b" * 64, "provenance": "official",
        "endpoint": "status=running", "agent_loss": "pass_through after agent loss",
        "guest_reboot": "pass_through after reboot", "watchdog": "watchdog cleaned",
        "vm_removal": "media.vm_remove status=removed absent", "baseline": 10.0,
        "degraded": 1500.0, "recovery": 10.0, "stale": "refused", "degraded_relaunched": False,
        "clear_isolated": True, "physical_leg": "applied", "production": "built",
        "claims": ["c1"],
    }
    mod.REPO = tmp_path
    mod.emit(argparse.Namespace(), dict(vals, capture_complete=True))
    canon_ev = tmp_path / "docs/validation/capability-plan/h04-windivert-host-proof-evidence.json"
    canon_doc = tmp_path / "docs/validation/h04-windivert-host-proof.md"
    assert canon_ev.exists() and canon_doc.exists()
    evj = _json.loads(canon_ev.read_text(encoding="utf-8"))
    assert evj["evidence_document"] == "h04-windivert-host-proof.md"
    doc = canon_doc.read_text(encoding="utf-8")
    assert "transcripts/h04-windivert-host-proof.txt" in doc
    assert "capability-plan/h04-windivert-host-proof-evidence.json" in doc
    # Incomplete run: partial names, and refs must point to them.
    mod.emit(argparse.Namespace(), dict(vals, capture_complete=False))
    part_ev = tmp_path / "docs/validation/capability-plan/h04-windivert-host-proof-evidence.partial.json"
    part_doc = tmp_path / "docs/validation/h04-windivert-host-proof.partial.md"
    assert part_ev.exists() and part_doc.exists()
    evj2 = _json.loads(part_ev.read_text(encoding="utf-8"))
    assert evj2["status"] == "not_executed"
    assert evj2["evidence_document"] == "h04-windivert-host-proof.partial.md"
    doc2 = part_doc.read_text(encoding="utf-8")
    assert "transcripts/h04-windivert-host-proof.partial.txt" in doc2
    assert "capability-plan/h04-windivert-host-proof-evidence.partial.json" in doc2
    assert "transcripts/h04-windivert-host-proof.txt." not in doc2
