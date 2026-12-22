"""Reconcile pytest receipts from one Windows workflow attempt and Python minor."""

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SYNTHETIC = "tests.unit.test_i167_10038_capture_synthetic::test_synthetic_leg_raises_10038"
XFAIL = {"type": "pytest.xfail", "message": "the synthetic leg raises WinError 10038 by design"}
REQUIRED = {
    "tests.unit.test_b03_stdio_proxy::test_default_mode_autostarts_controller_when_absent",
    "tests.unit.test_d05_pool_census::test_the_guardrail_is_red_on_the_unpooled_base",
}
# Exact pytest messages, not prefixes. A listed case may also pass on both hosts.
INCOMPATIBLE = {
    "native": {
        "tests.unit.test_remote_extra::test_composer_mechanics_execute_under_real_powershell": "local-only lane: on GitHub runners the composed credential chain inside Invoke-Command -ScriptBlock fails with nulls + exit 0 (captured 2026-10-09 PR #47: p0_len=24 proves the payload crosses stdin, yet user/payload_ok null, hostcred_ok false, err0='You cannot call a method on a null-valued expression') — a headless-runner PowerShell behavior no dev box reproduces. The two-secret contract is pinned host-independently by test_two_secret_param_mapping / the put/get host-cred tests; syntax by the parse lane.",
        "tests.unit.test_remote_transfer_scripts::test_get_chunk_loop_reassembles_multichunk_payload": "local-only lane: on GitHub runners the transport-stripped chunk loop returns EMPTY output across three instrumented runs (captured 2026-10-09 PR #47: OUTB64 echo empty while the length check and builder pins hold; Seek mutation probe bites on dev hosts) — the same headless-runner PowerShell behavior that gates the composer lane. Reassembly semantics stay pinned structurally: Seek present, 3-multiple chunk constant, short-read accumulation loop, -ErrorAction Stop per hop, parse lane over every matrix cell.",
    },
    "hyperv": {
        "tests.unit.test_uia_exact_title_process_scope::test_exact_title_scope_resolves_the_requested_process_when_the_other_enumerates_first": "no_interactive_desktop: the UIA desktop exposes no top-level window on this host (no interactive desktop, or UIA unavailable)",
        "tests.unit.test_uia_exact_title_process_scope::test_exact_title_scope_returns_every_survivor_owned_by_the_requested_process": "no_interactive_desktop: the UIA desktop exposes no top-level window on this host (no interactive desktop, or UIA unavailable)",
        "tests.unit.test_uia_refs_actions::test_helper_no_selector_snapshot_serves_the_foreground_window": "no interactive desktop: GetForegroundWindow returned zero on this box",
        "tests.unit.test_uia_refs_actions::test_helper_wait_gone_by_ref_polls_ref_liveness": "no interactive desktop: GetForegroundWindow returned zero on this box",
        "tests.unit.test_uia_refs_actions::test_snapshot_ref_lifecycle_under_real_powershell": "no usable foreground window: GetForegroundWindow returned zero on this box",
        "tests.unit.test_uia_refs_actions::test_process_filter_applies_in_hwnd_and_title_branches": "no interactive desktop: GetForegroundWindow returned zero on this box",
        "tests.unit.test_uia_refs_actions::test_ref_liveness_probe_and_gone_wait_semantics": "no_child_window: the probe child window never appeared",
    },
}


def receipt(path: Path, lane: str) -> dict[str, bool]:
    root = ET.parse(path).getroot()
    if root.tag != "testsuites" or len(root) != 1 or root[0].tag != "testsuite":
        raise ValueError(f"Unexpected JUnit structure: {path}")
    suite = root[0]
    if len(suite) < 2799 or suite.get("tests") != str(len(suite)):
        raise ValueError(f"Invalid unit count: {path}")
    if suite.get("errors") != "0" or suite.get("failures") != "0":
        raise ValueError(f"JUnit failure: {path}")

    passed: dict[str, bool] = {}
    for case in suite:
        cls, name = case.attrib["classname"], case.attrib["name"]
        key = f"{cls}::{name}"
        if case.tag != "testcase" or not cls or not name or "::" in cls or key in passed:
            raise ValueError(f"Invalid or duplicate identity: {lane} {key}")
        if set(case.attrib) != {"classname", "name", "time"}:
            raise ValueError(f"Unexpected pytest attributes: {lane} {key}")
        passed[key] = not len(case)
        if passed[key]:
            continue
        if len(case) != 1 or case[0].tag != "skipped" or len(case[0]):
            raise ValueError(f"Unexpected outcome: {lane} {key}")
        if key == SYNTHETIC:
            if case[0].attrib != XFAIL:
                raise ValueError(f"Invalid synthetic xfail: {lane}")
        elif key not in INCOMPATIBLE[lane] or case[0].attrib != {
            "type": "pytest.skip",
            "message": INCOMPATIBLE[lane][key],
        }:
            raise ValueError(f"Unexpected skip: {lane} {key} {case[0].attrib}")

    if passed.get(SYNTHETIC) is not False or suite.get("skipped") != str(len(passed) - sum(passed.values())):
        raise ValueError(f"Missing strict xfail or inconsistent skipped count: {lane}")
    for key in REQUIRED:
        name = key.split("::", 1)[1]
        if not passed.get(key) or sum(case.get("name") == name for case in suite) != 1:
            raise ValueError(f"Missing unique required pass: {lane} {key}")
    return passed


def verify(directory: str, minor: str, revision: str, attempt: str) -> None:
    if (
        minor not in {"3.10", "3.11", "3.12"}
        or not re.fullmatch(r"[0-9a-f]{40}", revision)
        or not re.fullmatch(r"[1-9][0-9]*", attempt)
    ):
        raise ValueError("Invalid matrix identity")
    suffix = f"{minor}-{attempt}-{revision}"
    reports = {
        lane: receipt(Path(directory) / f"{lane}-{suffix}" / f"{lane}-junit.xml", lane)
        for lane in INCOMPATIBLE
    }
    if reports["native"].keys() != reports["hyperv"].keys():
        raise ValueError("Native/container test inventories differ")
    for lane, other in (("native", "hyperv"), ("hyperv", "native")):
        for key in INCOMPATIBLE[lane]:
            if not reports[other].get(key):
                raise ValueError(f"Missing ordinary pass: {other} {key}")
            if not reports[lane][key]:
                print(f"{lane} skip covered by {other} PASS: {key}")
        results = reports[lane]
        print(
            f"{lane}-{suffix} total={len(results)} passed={sum(results.values())} "
            f"skipped={len(results) - sum(results.values()) - 1} synthetic_xfail=1"
        )


if __name__ == "__main__":
    verify(*sys.argv[1:])
