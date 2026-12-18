"""Issue #46 supplementary coverage — the gaps the FROZEN checks leave open.

The frozen file `tests/unit/test_f06_visual_grounding.py` pins the contract:
the six statuses, the adapters, the consensus, the frame identity, the audit
row and the composite click. This file closes what it deliberately does not
assert, because a false green is still possible without it.

The Phase-3 round-3 critic (R3-001..R3-010) found ten defects that the
frozen file could not see. Every CODE defect among them now has a
DISCRIMINATING regression here — a test that fails against the round-2
implementation and passes against the current one. R3-009 is the ONE
exception: it is a generated-artifact repair, validated by `verify-generated`
and `verify-checkpoint`, and it carries no pytest regression by nature.

  * R3-001 the DISABLED arm must carry the observed frame's canonical
    identity, hash and dimensions — not an empty frame;
  * R3-002 a FAILED OBSERVATION must be normalized to a grounding status and
    audited exactly once, and every terminal path must be audited once;
  * R3-003 a missing, mismatched or non-head-native head must be REFUSED —
    never papered over with an identity conversion;
  * R3-004 the deadline must be checked after EVERY response (a late LAST
    sample is not evidence) and the response body must be read through a
    bounded stream;
  * R3-005 a click's audit row must be `console_input` and must carry the
    SAME error class the public envelope carries;
  * R3-006 a missing final frame must be an honest partial-action failure,
    never an audited success;
  * R3-007 an invalid region and an unconfirmed click must be the SHARED
    invalid-input and policy faults, not grounding statuses;
  * R3-008 the locate must return the annotated crop;
  * R3-010 the coverage claim must match what this file actually carries.

The Phase-3 round-4 critic then found six more defects in the round-3
implementation, and each of those has a discriminating regression here too:

  * R4-001 a point that lands in a LETTERBOX BAND must be refused as an
    unusable answer, not raise the console layer's ConsoleError out of the
    locate with no audit row;
  * R4-002 an EMPTY region is not "no region": it must be refused as invalid
    input rather than silently sending the whole frame to the backend;
  * R4-003 a non-2xx response (a 3xx redirect included) must be refused, not
    decoded into an answer;
  * R4-004 a click whose console_input category is DISABLED must be the
    shared policy fault, audited as a grounding refusal, and refused BEFORE
    the capture — nothing may leave the host;
  * R4-005 an answer with no `found` field is MALFORMED and must never become
    a click-eligible point;
  * R4-006 a shared caller fault must not borrow a VISUAL status in its audit
    row: `unavailable` says the backend or the capture failed, which is not
    what happened.

R4-007 (the plan's coverage claim) and R4-008 (a stale disabled-arm
sentence) are DOCUMENTATION findings: they are closed in the plan and the
issue summary, and they carry no code regression here.

The Phase-3 round-5 critic then found two more code defects and one
documentation defect:

  * R5-001 the region the caller bounded must be reported on EVERY terminal
    answer and carried into the audit result — it is the evidence of what was
    searched, and a negative outcome must carry it too;
  * R5-002 a late FINAL response that FAILED must be a timeout, not the fault
    it arrived with: the deadline is checked whether a sample returned or
    raised;
  * R5-003 the plan's disposition rows and this file's prose must agree.

These are ADDITIVE checks authored after the red checkpoint, in their own new
file, so no frozen file is touched.
"""

from __future__ import annotations

import io
import json
import sys
import threading
import time

import pytest
from test_f06_visual_grounding import (
    _GUIDS,
    _KEY_ENV,
    _SECRET,
    _TARGET,
    _audit_rows,
    _cfg,
    _grounding,
    _install_backend,
)
from test_f06_visual_grounding import _install_fleet as _install_fleet_by_name


def _install_fleet(monkeypatch, vms, hashes, **kwargs):
    """The frozen fleet, with a capture that resolves a GUID as well.

    FB-017: the fallback post-click capture now captures by the clicked
    frame's canonical `vm_id`, which is what the production capture does
    (it addresses the VM by its GUID). The frozen fake looks the VM up by
    `vm_id or vm_name`, so it can only answer a NAME - with the pin in
    place the fallback capture raised a lookup failure and every click
    looked like a partial action. This wrapper resolves a GUID to its VM
    the way the console layer does, so the fleet keeps answering the
    capture the module actually asks for."""
    from hyperv_mcp import console as cm

    state = _install_fleet_by_name(monkeypatch, vms, hashes=hashes, **kwargs)
    by_id = {guid: name for name, guid in vms.items()}
    real = cm.screenshot

    def fake_shot(cfg, vm_name="", width=0, height=0, save_path="",
                  vm_id="", **rest):
        name = by_id.get(vm_id) or vm_name
        return real(cfg, name, width=width, height=height,
                    save_path=save_path, vm_id="", **rest)

    monkeypatch.setattr(cm, "screenshot", fake_shot)
    return state


def _answer(point=None, found=True):
    body = {"found": found}
    if found:
        body.update(point=list(point or [240, 135]), image_size=[480, 270])
    return body


def _disabled_cfg(audit: str = ""):
    """A Config with NO grounder block: the backend is switched off."""
    from hyperv_mcp.config import Config

    data = {"allowed_vm_patterns": ["*"], "destructive": {"console_input": True}}
    if audit:
        data["audit_log_path"] = audit
    return Config.from_dict(data)


# ---------------------------------------------------------------------------
# R3-001 — the disabled arm carries the OBSERVED frame
# ---------------------------------------------------------------------------

def test_the_disabled_arm_carries_the_observed_frame(monkeypatch, tmp_path):
    """AC4: `disabled` names the frame it was taken against.

    The round-2 implementation answered `disabled` with an ALL-EMPTY frame:
    the status said "there is no backend" but carried no evidence of WHAT
    was on screen when it said so. The disabled arm is a real observation, so
    it carries the same canonical identity every other arm carries."""
    grounding = _grounding("extra disabled frame")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _disabled_cfg(audit=str(tmp_path / "audit.jsonl"))
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "disabled", answer
    assert answer["ok"] is False, answer
    frame = answer["frame"]
    assert frame["vm_id"] == _GUIDS["vm-a"], frame
    assert frame["vm_name"] == "vm-a", frame
    assert frame["frame_hash"] == "a" * 64, frame
    assert frame["width"] == 1920 and frame["height"] == 1080, frame
    assert frame["boot_epoch"] == 1700000000, frame
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


# ---------------------------------------------------------------------------
# R3-002 — a failed observation is normalized and audited exactly once
# ---------------------------------------------------------------------------

def test_a_failed_observation_answers_unavailable_and_is_audited_once(
        monkeypatch, tmp_path):
    """AC4/AC6: a capture failure is a grounding status, not an escape.

    The round-2 implementation let the console layer's ConsoleError escape
    `locate()` entirely: the caller saw an exception with no audit row at
    all, so the grounding attempt left no trace."""
    grounding = _grounding("extra observation failure")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog
    from hyperv_mcp import console as cm

    auditlog.init(cfg)

    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})

    def boom(cfg, vm_name="", vm_id=""):
        raise cm.ConsoleError("the display adapter is not answering")

    monkeypatch.setattr(cm, "get_display_info", boom)

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert answer["ok"] is False, answer
    assert "display adapter" in answer["error"], answer
    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert len(locate_rows) == 1, rows
    assert locate_rows[0]["ok"] is False, locate_rows[0]
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


def test_every_terminal_outcome_is_audited(monkeypatch, tmp_path):
    """AC6: the audit row exists for EVERY terminal outcome, not two.

    The frozen file audits only `located` and `not_found`, so the timeout,
    the unavailable, the low-confidence, the disabled arm, the click
    completion and the UNCONFIRMED refusal could all go unaudited and stay
    green."""
    grounding = _grounding("extra audit coverage")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog
    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64, "b" * 64]})

    _install_backend(monkeypatch, grounding, [_answer()])
    assert grounding.locate(cfg, "vm-a", _TARGET)["status"] == "located"

    _install_backend(monkeypatch, grounding, [_answer(found=False)])
    assert grounding.locate(cfg, "vm-a", _TARGET)["status"] == "not_found"

    _install_backend(monkeypatch, grounding, ["timeout"])
    assert grounding.locate(cfg, "vm-a", _TARGET)["status"] == "timeout"

    _install_backend(monkeypatch, grounding, ["unavailable"])
    assert grounding.locate(cfg, "vm-a", _TARGET)["status"] == "unavailable"

    # Three samples that describe three DIFFERENT points: no cluster reaches
    # a strict majority, so the answer is low_confidence, not a point.
    _install_backend(monkeypatch, grounding, [_answer(point=[10, 10]),
                                              _answer(point=[200, 100]),
                                              _answer(point=[400, 200])])
    assert grounding.locate(cfg, "vm-a", _TARGET)["status"] == "low_confidence"

    # The DISABLED arm is a terminal outcome too.
    disabled_cfg = _disabled_cfg(audit=str(audit))
    assert grounding.locate(disabled_cfg, "vm-a", _TARGET)["status"] == "disabled"

    # An UNCONFIRMED click is a terminal outcome too.
    from hyperv_mcp import policy

    with pytest.raises(policy.PolicyDenied):
        grounding.click_target(cfg, "vm-a", _TARGET, confirm=False)

    rows = _audit_rows(str(audit))
    statuses = {
        r["result"]["status"]
        for r in rows
        if isinstance(r.get("result"), dict) and "status" in r["result"]
    }
    assert {"located", "not_found", "timeout", "unavailable",
            "low_confidence", "disabled"} <= statuses, statuses
    assert len(rows) >= 7, rows
    for row in rows:
        assert _SECRET not in json.dumps(row, default=str), row
        assert "F06-BACKEND-BODY-MARKER" not in json.dumps(row, default=str), row
        assert isinstance(row.get("detail"), str) and row["detail"], row


# ---------------------------------------------------------------------------
# R3-003 — the head must be known, matching and native
# ---------------------------------------------------------------------------

def test_a_missing_head_is_refused(monkeypatch, tmp_path):
    """AC3: without a known head there is no head space to map into.

    The round-2 implementation fell back to an IDENTITY conversion, so a
    frame whose head is unknown produced a point that looked like a
    head-space coordinate but was in frame space — and a confirmed click
    would have acted on it. Both the display read AND the capture must
    report the head, and the two must agree."""
    grounding = _grounding("extra missing head")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    from PIL import Image

    from hyperv_mcp import console as cm
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    def headless(cfg, vm_name="", vm_id=""):
        return {"ok": True, "vm_name": vm_name, "boot_epoch": 1700000000}

    def headless_shot(cfg, vm_name="", width=0, height=0, save_path="",
                      vm_id="", **kw):
        key = vm_id or vm_name
        meta = {"ok": True, "vm_id": _GUIDS[key], "vm_name": key,
                "width": width, "height": height, "frame_hash": "a" * 64,
                "used_fallback": False, "content_rect": [0, 0, width, height]}
        return cm.Frame.from_image(Image.new("RGB", (width, height)),
                                   "image/png"), meta

    monkeypatch.setattr(cm, "get_display_info", headless)
    monkeypatch.setattr(cm, "screenshot", headless_shot)

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert "point" not in answer, answer
    assert "head" in answer["error"], answer


def test_a_capture_that_is_not_head_native_is_refused(monkeypatch, tmp_path):
    """AC3: a downsample is not a head-native observation.

    A frame captured BELOW the head's native resolution grounds a small
    target against pixels that are not the screen's, so the capture is
    refused rather than accepted at the wrong scale."""
    grounding = _grounding("extra non-native capture")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    from PIL import Image

    from hyperv_mcp import console as cm
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    def small_shot(cfg, vm_name="", width=0, height=0, save_path="",
                   vm_id="", **kw):
        key = vm_id or vm_name
        meta = {"ok": True, "vm_id": _GUIDS[key], "vm_name": key,
                "width": 1280, "height": 720, "frame_hash": "a" * 64,
                "used_fallback": False, "head_resolution": [1920, 1080],
                "content_rect": [0, 0, 1280, 720]}
        return cm.Frame.from_image(Image.new("RGB", (1280, 720)), "image/png"), meta

    monkeypatch.setattr(cm, "screenshot", small_shot)

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert "native" in answer["error"], answer
    assert "point" not in answer, answer


# ---------------------------------------------------------------------------
# R3-004 — the deadline bounds the WHOLE exchange, and the body is bounded
# ---------------------------------------------------------------------------

def test_a_late_last_sample_is_not_evidence(monkeypatch, tmp_path):
    """AC4: a sample that arrives after the budget expired proves nothing.

    The round-2 implementation checked the deadline only BEFORE a sample, so
    a slow LAST sample could be accepted and the answer would be `located`
    on a point that arrived after the configured budget was spent."""
    grounding = _grounding("extra late final sample")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"), timeout_s=1, samples=2)
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    backend = _install_backend(monkeypatch, grounding, [_answer()],
                                delays=[0.05, 1.5])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "timeout", answer
    assert backend["calls"] == 2, backend
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


def test_the_aggregate_deadline_bounds_the_samples(monkeypatch, tmp_path):
    """AC4: the configured timeout bounds the WHOLE exchange.

    A backend that answers slowly must not be asked again after the budget
    expired: with a one-second budget and a backend that takes 1.5 s per
    sample, exactly ONE sample may start and the answer must be a timeout."""
    grounding = _grounding("extra aggregate deadline")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"), timeout_s=1)
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    backend = _install_backend(monkeypatch, grounding, [_answer()], delays=[1.5])

    started = time.monotonic()
    answer = grounding.locate(cfg, "vm-a", _TARGET)
    elapsed = time.monotonic() - started

    assert answer["status"] == "timeout", answer
    assert backend["calls"] == 1, (
        f"no sample may start after the budget expired; the backend was "
        f"asked {backend['calls']} times")
    assert elapsed < 4, (elapsed, answer)
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


def test_the_backend_answer_is_read_through_a_bounded_stream(monkeypatch):
    """AC4: the response body is capped WHILE it is read.

    The round-2 implementation read the whole body and only then checked the
    cap, so an oversized answer was buffered in full before it was
    refused."""
    import httpx2

    grounding = _grounding("extra bounded response")

    class _Response:
        def __init__(self, body):
            self.status_code = 200
            self.request = None
            self._body = body

        def iter_bytes(self):
            for index in range(0, len(self._body), 1024):
                yield self._body[index:index + 1024]

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class _Client:
        def __init__(self, body):
            self._body = body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def stream(self, method, url, json=None, headers=None):
            return _Response(self._body)

    def install(body):
        monkeypatch.setattr(
            httpx2, "Client",
            lambda *a, **k: _Client(body))

    install(b"x" * (grounding.MAX_RESPONSE_BYTES + 1))
    with pytest.raises(grounding.GrounderError) as caught:
        grounding._post_json("http://127.0.0.1:9/v1/chat/completions", {},
                             {}, 5)
    assert caught.value.status == "unavailable", caught.value

    install(b'{"ok": true}')
    assert grounding._post_json("http://127.0.0.1:9/v1/chat/completions", {},
                                {}, 5) == {"ok": True}


# ---------------------------------------------------------------------------
# R3-005 / R3-006 — the click's row and its honest outcome
# ---------------------------------------------------------------------------

def test_the_click_row_is_console_input_and_shares_the_envelope_class(
        monkeypatch, tmp_path):
    """AC5/AC6: the click's row names the INPUT it dispatched.

    The round-2 implementation audited the click as a `read` with a
    hard-coded `console` class, so the row disagreed with the public
    envelope about the same fault — and mislabelled an input action as a
    read."""
    grounding = _grounding("extra click row category")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog, errors
    from hyperv_mcp import console as cm
    auditlog.init(cfg)
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    def broken_wait(cfg, vm_name="", **kw):
        raise cm.ConsoleError("the settle never returned a frame")


    monkeypatch.setattr(cm, "wait_frame_stable", broken_wait)

    with pytest.raises(cm.ConsoleError) as caught:
        grounding.click_target(cfg, "vm-a", _TARGET, confirm=True)

    envelope = errors.envelope(caught.value)
    rows = _audit_rows(str(audit))
    click_rows = [r for r in rows
                  if r.get("tool") == "hyperv_console_click_target"]
    assert click_rows, rows
    row = click_rows[-1]
    assert row["category"] == "console_input", row
    assert row["ok"] is False, row
    assert row["error_class"] == envelope["error_class"], (row, envelope)
    assert row["error_class"] == "transport", row
    assert row["result"]["clicked"] is True, row
    # The click WAS dispatched; only the settle failed, so the row must say
    # so rather than claim the action never happened.
    assert len(fleet["clicks"]) == 1, fleet


def test_a_missing_final_frame_is_an_audited_partial_failure(
        monkeypatch, tmp_path):
    """AC7: the click's own evidence is reported honestly.

    The round-2 implementation audited the click as `ok` even when the
    post-click frame could not be captured, so the row claimed a complete
    action whose evidence was missing."""
    grounding = _grounding("extra missing final frame")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog
    from hyperv_mcp import console as cm
    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    calls = {"n": 0}
    real_shot = cm.screenshot

    def flaky_shot(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] > 1:
            raise cm.ConsoleError("the post-click capture failed")
        return real_shot(*args, **kwargs)

    monkeypatch.setattr(cm, "screenshot", flaky_shot)

    answer = grounding.click_target(cfg, "vm-a", _TARGET, confirm=True)

    assert answer["clicked"] is True, answer
    assert answer["ok"] is False, answer
    assert answer["final_frame_error"], answer
    assert answer["before_hash"] == "a" * 64, answer
    rows = _audit_rows(str(audit))
    click_rows = [r for r in rows
                  if r.get("tool") == "hyperv_console_click_target"]
    assert click_rows, rows
    row = click_rows[-1]
    assert row["ok"] is False, row
    assert row["result"]["final_frame_error"], row


# ---------------------------------------------------------------------------
# R3-007 — the shared invalid-input and policy faults
# ---------------------------------------------------------------------------

def test_an_invalid_region_is_the_shared_invalid_fault(monkeypatch, tmp_path):
    """AC9: a region outside the frame is the CALLER's mistake.

    The round-2 implementation reported an invalid region as a backend
    `unavailable` — a status that blames the backend for a request it never
    received."""
    grounding = _grounding("extra invalid region")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog, errors
    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    with pytest.raises(ValueError) as caught:
        grounding.locate(cfg, "vm-a", _TARGET, region=[100, 100, 5000, 5000])

    envelope = errors.envelope(caught.value)
    assert envelope["error_class"] == "invalid", envelope
    # The ROW must not borrow a grounding status either: `unavailable` says
    # the backend or the capture failed, which is not what happened.
    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert locate_rows, rows
    assert locate_rows[-1]["error_class"] == "invalid", locate_rows[-1]
    assert locate_rows[-1]["result"]["status"] == "invalid", locate_rows[-1]


def test_an_invalid_region_on_the_click_is_the_shared_invalid_fault(
        monkeypatch, tmp_path):
    """AC7/AC9: the click's own row names the shared fault too.

    The composite click audits its own attempt, so a caller fault that
    reaches it must not be recorded as a grounding status in that row
    either."""
    grounding = _grounding("extra invalid region on the click")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog
    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    with pytest.raises(ValueError):
        grounding.click_target(cfg, "vm-a", _TARGET,
                               region=[100, 100, 5000, 5000], confirm=True)

    rows = _audit_rows(str(audit))
    click_rows = [r for r in rows
                  if r.get("tool") == "hyperv_console_click_target"]
    assert click_rows, rows
    assert click_rows[-1]["error_class"] == "invalid", click_rows[-1]
    assert click_rows[-1]["result"]["status"] == "invalid", click_rows[-1]
    assert click_rows[-1]["category"] == "console_input", click_rows[-1]


def test_an_unconfirmed_click_is_the_shared_policy_fault(monkeypatch, tmp_path):
    """AC7: the confirm is unconditional and the click never happens.

    `disabled` means "no grounder block". A configured backend whose click
    was not confirmed is the repository's shared POLICY fault, so the public
    result must be an error, not a quiet `disabled` answer."""
    grounding = _grounding("extra unconfirmed click")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog, errors, policy
    auditlog.init(cfg)
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    with pytest.raises(policy.PolicyDenied) as caught:
        grounding.click_target(cfg, "vm-a", _TARGET, confirm=False)

    envelope = errors.envelope(caught.value)
    assert envelope["error_class"] == "policy", envelope
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet
    rows = _audit_rows(str(audit))
    click_rows = [r for r in rows
                  if r.get("tool") == "hyperv_console_click_target"]
    assert click_rows, rows
    assert click_rows[-1]["error_class"] == "policy", click_rows[-1]
    assert click_rows[-1]["ok"] is False, click_rows[-1]
    # The row must not borrow `disabled` — that status means "no grounder
    # block", and a refusal is a fault, not a visual answer.
    assert click_rows[-1]["result"]["status"] != "disabled", click_rows[-1]
    assert click_rows[-1]["result"]["status"] == "refused", click_rows[-1]


# ---------------------------------------------------------------------------
# R3-008 — the annotated crop
# ---------------------------------------------------------------------------

def test_the_locate_returns_an_annotated_crop(monkeypatch, tmp_path):
    """AC4: the locate hands the caller the crop it searched.

    Issue #46 promises an annotated crop of the chosen point; without it the
    caller cannot see WHAT the answer refers to."""
    from PIL import Image

    grounding = _grounding("extra annotated crop")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    crop = answer.get("annotated_crop")
    assert crop, sorted(answer)
    marked = Image.open(io.BytesIO(crop))
    assert marked.size == (1920, 1080), marked.size
    colors = {pixel for _, pixel in marked.convert("RGB").getcolors(maxcolors=100000)}
    assert (255, 0, 0) in colors, "the agreed point must be marked on the crop"


# ---------------------------------------------------------------------------
# the coverage the frozen file already pins
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("spec,expected", [
    ("timeout", "timeout"),
    ("unavailable", "unavailable"),
])
def test_every_transport_failure_carries_the_frame_and_acts_on_nothing(
        monkeypatch, tmp_path, spec, expected):
    """AC4: a transport failure keeps the frame and dispatches nothing."""
    grounding = _grounding("extra transport failure")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [spec])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == expected, answer
    assert answer["ok"] is False
    frame = answer["frame"]
    assert frame["vm_id"] == _GUIDS["vm-a"], frame
    assert frame["frame_hash"] == "a" * 64, frame
    assert frame["width"] and frame["height"], frame
    assert not any("ready" in str(k).lower() for k in answer), answer
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


def test_a_malformed_answer_carries_the_frame_and_acts_on_nothing(
        monkeypatch, tmp_path):
    """AC4: an unusable answer is a failure with the frame, not a point."""
    grounding = _grounding("extra malformed answer")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer(point=["a", "b"])])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert answer["frame"]["frame_hash"] == "a" * 64, answer
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


def test_the_click_is_actor_keyed_and_console_scoped():
    """AC5/AC7: the action path does not bypass the admission stage.

    The grounding click dispatches console input, so it must be actor-keyed
    exactly like the console input tools, and it must carry the console
    lease scope so a console lease excludes it."""
    from hyperv_mcp import admission
    from hyperv_mcp import server as server_module

    assert "hyperv_console_click_target" in admission._ACTOR_KEYED_TOOLS, (
        "the grounding click dispatches console input and must be "
        "actor-keyed")
    scope = server_module._tool_scope("hyperv_console_click_target")
    assert scope == "console", scope


def test_the_request_grammar_matches_the_configured_adapter(monkeypatch, tmp_path):
    """AC3: the instruction and the adapter must agree.

    A model asked for pixels whose answer is read as normalized coordinates
    (or the other way round) is silently MISLOCATED, and a confirmed click
    would then act on the wrong point. The instruction is selected by the
    same coord_format the adapter reads."""
    grounding = _grounding("extra request grammar")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"), coord_format="qwen25vl")
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    backend = _install_backend(monkeypatch, grounding, [_answer()])

    grounding.locate(cfg, "vm-a", _TARGET)
    sent = json.dumps(backend["payloads"][0]).lower()
    assert "pixels" in sent, sent
    assert "normalized" not in sent, sent

    cfg3 = _cfg(audit=str(tmp_path / "audit.jsonl"), coord_format="qwen3vl")
    backend3 = _install_backend(monkeypatch, grounding, [_answer()])
    grounding.locate(cfg3, "vm-a", _TARGET)
    sent3 = json.dumps(backend3["payloads"][0]).lower()
    assert "normalized" in sent3, sent3
    assert "pixels" not in sent3, sent3


def test_an_out_of_range_normalized_point_is_refused(monkeypatch, tmp_path):
    """AC3: an unusable answer is refused, never clamped to an edge.

    A clamped edge point is a plausible-looking coordinate a confirmed click
    could act on, so the refusal has to happen in the adapter."""
    grounding = _grounding("extra out-of-range normalized")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"), coord_format="qwen3vl")
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer(point=[-500, 500])])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert "point" not in answer, answer
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


def test_the_click_attempt_is_audited_even_when_the_locate_refuses(
        monkeypatch, tmp_path):
    """AC6: the CLICK's own terminal outcome is audited.

    A confirmed click whose locate refused must not leave only a locate row
    behind - the action's identity and outcome are the record that matters."""
    grounding = _grounding("extra click audit")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog
    auditlog.init(cfg)
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer(found=False)])

    refused = grounding.click_target(cfg, "vm-a", _TARGET, confirm=True)

    assert refused["clicked"] is False, refused
    rows = _audit_rows(str(audit))
    click_rows = [r for r in rows
                  if r.get("tool") == "hyperv_console_click_target"]
    assert click_rows, rows
    assert click_rows[-1]["result"]["status"] == "not_found", click_rows[-1]
    assert click_rows[-1]["detail"], click_rows[-1]
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


def test_a_grounder_block_without_a_coordinate_format_is_refused():
    """AC2: a misconfigured backend fails at LOAD time.

    Without a format the tools would publish and then fail every answer as
    'unavailable' — a failure at the point of use, not at the point of
    configuration."""
    from hyperv_mcp.config import Config, ConfigError

    block = {"base_url": "http://127.0.0.1:9/v1", "model": "m",
             "api_key_env": _KEY_ENV, "timeout_s": 5, "samples": 3}
    with pytest.raises(ConfigError):
        Config.from_dict({"grounder": dict(block)})
    with pytest.raises(ConfigError):
        Config.from_dict({"grounder": dict(block, coord_format="llava")})


def test_a_normalized_answer_without_an_image_size_still_locates(
        monkeypatch, tmp_path):
    """AC3: the normalized adapter must not require a field it never asked for.

    The request grammar for `qwen3vl` asks for a normalized point only, so
    requiring the image size would reject every answer the backend gives and
    the configured backend could never locate or click anything."""
    grounding = _grounding("extra normalized without image size")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"), coord_format="qwen3vl")
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding,
                      [{"found": True, "point": [500, 500]}])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "located", answer
    assert tuple(answer["frame_point"]) == (960, 540), answer


# ---------------------------------------------------------------------------
# R4-001..R4-005 — the round-4 critic's findings
# ---------------------------------------------------------------------------

def test_a_letterbox_band_point_is_refused_as_an_unusable_answer(
        monkeypatch, tmp_path):
    """AC4: a point on pixels that show nothing is not a point.

    The round-3 implementation mapped the agreed point into head space
    without checking the capture's content rectangle, so a point in a
    letterbox band made the console layer RAISE — out of the locate, with
    no audit row and no status. The band is refused as an unusable answer,
    so the call ends as a status with a row."""
    grounding = _grounding("extra letterbox band")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    # A 1920x1080 frame whose VISIBLE content is only 1920x1000: the last
    # eighty rows are a letterbox band that shows nothing.
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]},
                   rect=[0, 0, 1920, 1000])
    # The model points at (960, 1040) — inside the frame, inside the band.
    _install_backend(monkeypatch, grounding,
                      [_answer(point=[240, 260])])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert "point" not in answer, answer
    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert len(locate_rows) == 1, rows
    assert locate_rows[0]["ok"] is False, locate_rows[0]


def test_an_empty_region_is_refused_and_sends_nothing(monkeypatch, tmp_path):
    """AC9: an empty region is not "no region".

    The round-3 implementation read an empty region as "no region", so a
    caller that narrowed the frame got the WHOLE frame sent to the
    backend — the bound the caller set, silently dropped. An empty region
    describes nothing, so it is the caller's mistake: the shared
    invalid-input fault."""
    grounding = _grounding("extra empty region")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    from hyperv_mcp import errors

    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    backend = _install_backend(monkeypatch, grounding, [_answer()])

    with pytest.raises(ValueError) as caught:
        grounding.locate(cfg, "vm-a", _TARGET, region=[])

    assert errors.envelope(caught.value)["error_class"] == "invalid"
    assert backend["calls"] == 0, (
        "nothing may be sent to the backend for an invalid region")


def test_a_non_2xx_response_is_refused_and_not_decoded(monkeypatch):
    """AC4: only a 2xx response carries an answer.

    The round-3 implementation refused only the 4xx and 5xx statuses, so a
    3xx redirect's body was decoded like an answer — and a redirect that
    carried `{"found": false}` would have been reported as "the target is
    absent", a NEGATIVE VISUAL RESULT the backend never made."""
    import httpx2

    grounding = _grounding("extra non-2xx")

    class _Response:
        def __init__(self, status, body):
            self.status_code = status
            self.request = None
            self._body = body

        def iter_bytes(self):
            yield self._body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class _Client:
        def __init__(self, status, body):
            self._status = status
            self._body = body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def stream(self, method, url, json=None, headers=None):
            return _Response(self._status, self._body)

    monkeypatch.setattr(
        httpx2, "Client",
        lambda *a, **k: _Client(302, b'{"found": false}'))

    with pytest.raises(httpx2.HTTPStatusError):
        grounding._post_json("http://127.0.0.1:9/v1/chat/completions", {},
                             {}, 5)


def test_a_disabled_console_category_refuses_before_the_capture(
        monkeypatch, tmp_path):
    """AC5: a click the operator has not enabled never costs a capture.

    The round-3 implementation gated the console_input category in the
    SERVER wrapper, outside the wrapper's own try: the denial escaped as a
    raw exception, and the only audit row it produced carried no category,
    no target and no structured result. The gate belongs to the grounding
    module: it refuses before the capture, writes a grounding row, and
    leaves as the shared policy fault."""
    grounding = _grounding("extra disabled category")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    from hyperv_mcp import auditlog, errors, policy
    from hyperv_mcp import console as cm
    from hyperv_mcp.config import Config

    # A config with the grounder block but WITHOUT the console_input
    # category: the click is not enabled.
    data = {"allowed_vm_patterns": ["*"],
            "grounder": {"base_url": "http://127.0.0.1:9/v1",
                         "model": "f06-fixture-model",
                         "api_key_env": _KEY_ENV,
                         "coord_format": "qwen25vl",
                         "timeout_s": 5, "samples": 3},
            "audit_log_path": str(audit)}
    cfg = Config.from_dict(data)
    auditlog.init(cfg)
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    backend = _install_backend(monkeypatch, grounding, [_answer()])
    captures = {"n": 0}
    real_shot = cm.screenshot

    def counting_shot(*args, **kwargs):
        captures["n"] += 1
        return real_shot(*args, **kwargs)

    monkeypatch.setattr(cm, "screenshot", counting_shot)

    with pytest.raises(policy.PolicyDenied) as caught:
        grounding.click_target(cfg, "vm-a", _TARGET, confirm=True)

    assert errors.envelope(caught.value)["error_class"] == "policy"
    assert captures["n"] == 0, "a refused click must not capture the screen"
    assert backend["calls"] == 0, "a refused click must not egress the frame"
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet
    rows = _audit_rows(str(audit))
    click_rows = [r for r in rows
                  if r.get("tool") == "hyperv_console_click_target"]
    assert click_rows, rows
    row = click_rows[-1]
    assert row["category"] == "console_input", row
    assert row["ok"] is False, row
    assert row["error_class"] == "policy", row
    assert row["detail"] == _TARGET, row
    assert row["result"]["status"] == "refused", row


def test_an_answer_without_a_found_field_is_malformed(monkeypatch, tmp_path):
    """AC3: the answer grammar requires `found`.

    The round-3 implementation excluded only an explicit `found: false`, so
    an answer that carried a point and NO `found` field was accepted as a
    located point — and a click would have acted on a point the backend
    never claimed. A malformed answer is `unavailable`."""
    grounding = _grounding("extra answer without found")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding,
                      [{"point": [240, 135], "image_size": [480, 270]}])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert "point" not in answer, answer
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


def test_the_region_is_reported_on_every_terminal_answer(monkeypatch,
                                                           tmp_path):
    """AC9: the region the caller bounded is EVIDENCE, on every path.

    The round-5 implementation reported the region only on a located
    answer and never copied it into the audit result, so the plan's promise
    — the region is reported in the answer and in the structured result —
    held only on the happy path. The region names what was searched, and
    that is exactly the evidence a negative outcome must also carry."""
    grounding = _grounding("extra region evidence")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    region = [100, 200, 700, 600]

    _install_backend(monkeypatch, grounding, [_answer()])
    located = grounding.locate(cfg, "vm-a", _TARGET, region=region)
    assert located["status"] == "located", located
    assert located["region"] == region, located

    _install_backend(monkeypatch, grounding, [_answer(found=False)])
    negative = grounding.locate(cfg, "vm-a", _TARGET, region=region)
    assert negative["status"] == "not_found", negative
    assert negative["region"] == region, negative

    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert len(locate_rows) == 2, rows
    for row in locate_rows:
        assert row["result"]["region"] == region, row


def test_a_late_final_failure_is_a_timeout(monkeypatch, tmp_path):
    """AC4: the deadline outranks the fault a late response arrived with.

    The round-5 implementation checked the deadline only when a sample
    RETURNED: both exception handlers continued without checking it, so a
    final sample that failed after the budget expired was reported as
    `unavailable` — the timeout precedence the plan promises applies to
    every response, not only to a successful one."""
    grounding = _grounding("extra late final failure")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"), timeout_s=1, samples=1)

    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    import httpx2

    def late_failure(url, payload, headers, timeout_s):
        time.sleep(1.2)
        raise httpx2.ConnectError("the connection dropped")

    monkeypatch.setattr(grounding, "_post_json", late_failure)

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "timeout", answer


def test_the_disabled_arm_validates_the_region_bounds(monkeypatch,
                                                       tmp_path):
    """AC9: an out-of-frame region is the CALLER's mistake, disabled or not.

    The round-6 implementation returned `disabled` before the region's
    BOUNDS were checked, so an out-of-frame region came back as a
    `disabled` answer and was copied into the audit row — an invalid region
    reported as a backend state. The bounds are validated against the
    observed frame before the disabled arm answers, and the shared
    invalid-input fault is what leaves."""
    grounding = _grounding("extra disabled out-of-frame region")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _disabled_cfg(audit=str(tmp_path / "audit.jsonl"))
    from hyperv_mcp import errors

    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})

    with pytest.raises(ValueError) as caught:
        grounding.locate(cfg, "vm-a", _TARGET, region=[100, 100, 5000, 5000])

    assert errors.envelope(caught.value)["error_class"] == "invalid"
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


def test_a_policy_refusal_reports_no_region(monkeypatch, tmp_path):
    """AC7: a PRE-SEARCH policy refusal searched nothing, so it names no
    region.

    The region the caller bounded is evidence of WHAT was searched. A
    refused click refuses before the search — before the capture and before
    the backend — so there is no search to report and the row carries the
    fault, not a region."""
    grounding = _grounding("extra refusal carries no region")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog, policy

    auditlog.init(cfg)
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    with pytest.raises(policy.PolicyDenied):
        grounding.click_target(cfg, "vm-a", _TARGET, region=[100, 200, 700, 600],
                               confirm=False)

    rows = _audit_rows(str(audit))
    click_rows = [r for r in rows
                  if r.get("tool") == "hyperv_console_click_target"]
    assert click_rows, rows
    assert click_rows[-1]["result"]["status"] == "refused", click_rows[-1]
    assert "region" not in click_rows[-1]["result"], click_rows[-1]
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


@pytest.mark.parametrize("order", [
    ("unavailable", "timeout"),
    ("timeout", "unavailable"),
])
def test_the_timeout_precedence_reaches_the_error_class(monkeypatch,
                                                         tmp_path, order):
    """AC4: the class FOLLOWS the status, in either arrival order.

    The round-6 implementation applied the timeout precedence to the
    STATUS only, so a failure that arrived first kept its class: an
    answer could say `timeout` and carry the class of the failure that
    happened to come first, and the audit row recorded both. The class
    now follows the status."""
    grounding = _grounding("extra timeout precedence")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"), timeout_s=5, samples=2)
    import httpx2

    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    specs = {"unavailable": httpx2.ConnectError("connection refused"),
             "timeout": httpx2.TimeoutException("read timeout")}
    calls = {"n": 0}

    def ordered_failures(url, payload, headers, timeout_s):
        spec = order[min(calls["n"], len(order) - 1)]
        calls["n"] += 1
        raise specs[spec]

    monkeypatch.setattr(grounding, "_post_json", ordered_failures)

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "timeout", answer
    assert answer["error_class"] == "timeout", answer


def _live_grounding_workers(before: set) -> list:
    """The `grounding-backend` worker threads that are still running.

    The exchange runs on a worker thread named `grounding-backend`, so the
    thread's own liveness is the evidence that the abandoned exchange
    ended. `before` holds the identities of the workers that were already
    running when the call started, so only the worker THIS call started is
    observed."""
    return [t.name for t in threading.enumerate()
            if t.name == "grounding-backend" and t.ident not in before]


def test_a_streaming_backend_cannot_outlive_the_aggregate_budget(
        monkeypatch):
    """AC4: the budget bounds the STREAM, not just the wait for it.

    An HTTP client's read timeout bounds the inactivity BETWEEN reads, so a
    backend that keeps dribbling bytes could hold the call open past the
    budget the caller was promised — the byte cap limits bytes, not
    elapsed time. The deadline is therefore enforced while the body
    streams.

    FB-013: the deadline alone is not the whole claim. The abandoned
    exchange must be RELEASED, so the blocking read ends and the worker
    thread EXITS: a timeout that returns promptly while the worker keeps
    its socket open passes the elapsed-time check and still leaks."""
    import httpx2

    grounding = _grounding("extra streaming deadline")
    released = threading.Event()

    class _Response:
        status_code = 200
        request = None

        def iter_bytes(self):
            # A BLOCKING read: the first chunk never arrives inside the
            # budget, so a check that only runs BETWEEN chunks would
            # never see it. The aggregate bound must end the call even
            # though the transport is stuck inside one read. The read
            # ends when the caller RELEASES the exchange, so a released
            # exchange lets the worker finish.
            released.wait(timeout=30)
            yield b"x" * 8

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class _Client:
        def __init__(self, *a, **k):
            pass

        def close(self):
            # The release reaches the client, and the client unblocks the
            # read that is stuck inside the response.
            released.set()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def stream(self, method, url, json=None, headers=None):
            return _Response()

    monkeypatch.setattr(httpx2, "Client", _Client)

    before = {t.ident for t in threading.enumerate()
              if t.name == "grounding-backend"}
    started = time.monotonic()
    with pytest.raises(grounding.GrounderError) as caught:
        grounding._post_json("http://127.0.0.1:9/v1/chat/completions", {},
                             {}, 1)
    elapsed = time.monotonic() - started

    assert caught.value.status == "timeout", caught.value
    # The budget is ONE second: the call must end promptly even though the
    # transport is stuck inside a single blocking read.
    assert elapsed < 2.5, (elapsed, caught.value)
    # And the worker must END: the timeout is a bound on the exchange, not
    # only on the wait for it. A caller that gets its timeout promptly while
    # the worker keeps its socket open has leaked the exchange.
    deadline = time.monotonic() + 5.0
    alive = _live_grounding_workers(before)
    while alive and time.monotonic() < deadline:
        time.sleep(0.05)
        alive = _live_grounding_workers(before)
    assert not alive, (
        "the grounding-backend worker must have exited after the timeout; "
        f"still alive: {alive}")
    # The exchange must be RELEASED: the caller closes the client it
    # published, and the blocked read ends.
    assert released.is_set(), (
        "the abandoned exchange must be released, or the worker keeps its "
        "socket open")


def test_a_non_finite_model_size_is_a_malformed_answer(monkeypatch, tmp_path):
    """AC3: a non-finite dimension is malformed backend data.

    A JSON number may decode to infinity (`1e999`), and `int(inf)` raises
    OverflowError - neither a TypeError nor a ValueError, so the malformed
    answer path let it escape: the call ended with an exception, no status
    and no audit row."""
    grounding = _grounding("extra non-finite model size")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding,
                      [{"found": True, "point": [240, 135],
                        "image_size": [1e999, 1]}])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert "point" not in answer, answer
    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert len(locate_rows) == 1, rows
    assert locate_rows[0]["ok"] is False, locate_rows[0]


@pytest.mark.parametrize("point", [
    ["240", "135"],
    [True, False],
    ["240", 135],
    [10 ** 400, 135],
])
def test_a_badly_typed_coordinate_is_malformed(monkeypatch, tmp_path, point):
    """AC3: the point is a JSON NUMBER, or the answer is malformed.

    `float("240")` is 240.0 and `float(True)` is 1.0, so a numeric STRING or
    a boolean passed the conversion and became a located - and therefore
    click-eligible - point. A 400-digit INTEGER overflows the conversion
    and raised out of the answer path entirely. The answer grammar says the
    point is a number, so a badly-typed answer is refused."""
    grounding = _grounding("extra badly typed coordinate")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding,
                      [{"found": True, "point": point,
                        "image_size": [480, 270]}])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert "point" not in answer, answer
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


@pytest.mark.parametrize("image_size,point", [
    (["960", "540"], [240, 135]),
    # A divisor of 1 makes the model's own box 1x1, so the point has to be
    # inside it for the case to reach the boolean branch it is named for.
    ([True, True], [0, 0]),
    ([960.9, 540.9], [240, 135]),
    ([10 ** 400, 10 ** 400], [240, 135]),
])
def test_a_badly_typed_divisor_is_malformed(monkeypatch, tmp_path,
                                             image_size, point):
    """AC3: the divisor is a JSON INTEGER, or the answer is malformed.

    The image size is the qwen25vl scale factor between the image the
    model saw and the frame. A numeric STRING or a BOOLEAN divisor was
    coerced into a number - `int("960")` is 960 and `int(True)` is 1 - and
    a non-integral float was truncated, so a badly-typed answer could
    still become a located, and therefore click-eligible, point. A divisor
    beyond any real image is bounded out for the same reason: it is not a
    size, and it overflows the scaling arithmetic."""
    grounding = _grounding("extra badly typed divisor")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding,
                      [{"found": True, "point": point,
                        "image_size": image_size}])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert "point" not in answer, answer
    assert fleet["clicks"] == [] and fleet["inputs"] == [], fleet


def test_a_successful_click_is_audited_with_its_outcome(monkeypatch,
                                                          tmp_path):
    """AC6/AC7: the SUCCESSFUL click writes a row of its own.

    The locate's row says nothing about the ACTION: the row that matters for
    a completed model-proposed click is the one that names the dispatch, the
    settle's STOP REASON and the hashes around it. Nothing else in the suite
    pins the successful click's row, and the settle's reason was only ever
    asserted as a substring of the answer blob - which the always-present
    `stable` key satisfies whatever the reason actually was."""
    grounding = _grounding("extra successful click audit")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64, "b" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    answer = grounding.click_target(cfg, "vm-a", _TARGET, confirm=True)

    assert answer["ok"] is True, answer
    assert answer["clicked"] is True, answer
    rows = _audit_rows(str(audit))
    click_rows = [r for r in rows
                  if r.get("tool") == "hyperv_console_click_target"]
    assert len(click_rows) == 1, rows
    row = click_rows[0]
    assert row["ok"] is True, row
    assert row["category"] == "console_input", row
    assert row["result"]["status"] == "located", row
    assert row["result"]["clicked"] is True, row
    assert row["result"]["click_ok"] is True, row
    # The settle's reason, pinned by VALUE: the substring check the frozen
    # check uses is satisfied by the always-present `stable` key.
    assert row["result"]["stop_reason"] == answer["stop_reason"], row
    assert answer["stop_reason"], answer


# ---------------------------------------------------------------------------
# swarm-pr-review round (PR #172) — the audit-completeness and error-class
# regressions the base lanes and the micro lanes found.
#
# Every test here FAILS against the pre-review implementation and passes
# against the fixed one. The frozen acceptance file is byte-locked by the
# checkpoint manifest, so a defect it cannot see is closed here.
# ---------------------------------------------------------------------------


def test_a_policy_denied_locate_still_writes_its_audit_row(
        monkeypatch, tmp_path):
    """O7: a refusal is a terminal outcome, and it is AUDITED.

    The pre-review `locate()` caught only `GrounderError` and `ValueError`
    around the observation. The console layer's own VM-policy screen raises
    `policy.PolicyDenied` - a `RuntimeError` - so a policy-denied locate
    escaped the module with NO `hyperv_console_locate` row at all, while
    every other console tool in the repository keeps the record of its own
    refusal.

    The row must name the SHARED fault class the public envelope carries
    (`policy`), never a grounding status."""
    grounding = _grounding("extra policy denied locate row")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog, errors, policy

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    def denying_info(cfg_, vm_name="", vm_id=""):
        raise policy.PolicyDenied(
            "vm", "name does not match allowed_vm_patterns")

    from hyperv_mcp import console as cm
    monkeypatch.setattr(cm, "get_display_info", denying_info)

    with pytest.raises(policy.PolicyDenied) as caught:
        grounding.locate(cfg, "vm-a", _TARGET)

    envelope = errors.envelope(caught.value)
    assert envelope["error_class"] == "policy", envelope
    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert locate_rows, rows
    # EXACTLY ONE row: a second one would record the same attempt twice,
    # and the O7 contract is one row per terminal outcome.
    assert len(locate_rows) == 1, locate_rows
    row = locate_rows[0]
    assert row["ok"] is False, row
    assert row["error_class"] == "policy", row
    # The row must not borrow a grounding status: a refusal is a fault.
    assert row["result"]["status"] != "located", row


def test_a_dispatched_click_with_a_broken_final_capture_keeps_its_row(
        monkeypatch, tmp_path):
    """O7: a click that WAS dispatched must leave its audit row.

    The post-settle FALLBACK capture was guarded by `except GrounderError`
    only. A fault that is neither a grounding status nor a caller argument
    (a policy denial, a malformed capture request) escaped `click_target`
    with no click row - and the caller was told the click failed, so a
    retry double-clicked the target."""
    grounding = _grounding("extra dispatched click keeps its row")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64, "b" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    # The settle produced no image, so the click path takes the FALLBACK
    # capture; make that capture raise a fault that is NOT a GrounderError.
    real_observe = grounding._observe
    calls = {"n": 0}

    def observe_then_explode(cfg_, vm_name, vm_id):
        calls["n"] += 1
        if calls["n"] == 1:
            return real_observe(cfg_, vm_name, vm_id)
        raise ValueError("width/height must be within 160..4096")

    monkeypatch.setattr(grounding, "_observe", observe_then_explode)

    answer = grounding.click_target(cfg, "vm-a", _TARGET, confirm=True)

    # The click WAS dispatched: the answer says so, and so does the row.
    assert answer["clicked"] is True, answer
    assert answer["ok"] is False, answer
    assert answer["final_frame_error"], answer
    rows = _audit_rows(str(audit))
    click_rows = [r for r in rows
                  if r.get("tool") == "hyperv_console_click_target"]
    assert click_rows, rows
    # EXACTLY ONE click row: a second one would record the same attempt
    # twice, and the O7 contract is one row per terminal outcome.
    assert len(click_rows) == 1, click_rows
    row = click_rows[0]
    assert row["ok"] is False, row
    assert row["category"] == "console_input", row
    assert row["result"]["clicked"] is True, row
    assert row["result"]["final_frame_error"], row


def test_a_non_json_backend_body_is_a_backend_fault_not_a_caller_fault(
        monkeypatch, tmp_path):
    """O7: the class names the fault's ORIGIN.

    A backend that answers HTTP 200 with a body that is not JSON raises
    `json.JSONDecodeError` - a `ValueError` subclass - inside the answer
    reader. `errors.classify` maps every `ValueError` to `invalid`, the
    class for a bad CALLER argument, so the audit row blamed the caller
    for the backend's protocol failure. Every sibling malformed-answer
    path in the same sample loop records `transport`.

    The seam is driven through the REAL `_read_answer` (the fake
    `httpx2.Client` stands in for the transport, so the decode under test
    is the production one)."""
    grounding = _grounding("extra non json backend body")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    import httpx2

    class _Response:
        def __init__(self, body):
            self.status_code = 200
            self.request = None
            self._body = body

        def iter_bytes(self):
            yield self._body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class _Client:
        def __init__(self, body):
            self._body = body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def stream(self, method, url, json=None, headers=None):
            return _Response(self._body)

    monkeypatch.setattr(
        httpx2, "Client",
        lambda *a, **k: _Client(b"<html>not json at all</html>"))

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    # The backend's protocol fault, not the caller's invalid argument.
    assert answer["error_class"] == "transport", answer
    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert locate_rows, rows
    assert locate_rows[-1]["error_class"] == "transport", locate_rows[-1]


def test_an_oversized_backend_answer_is_a_transport_fault(
        monkeypatch, tmp_path):
    """O7: the class names the fault's ORIGIN.

    The 64 KiB cap refusal raises `GrounderError(STATUS_UNAVAILABLE)`, and
    the sample loop copied that STATUS into the shared class field. The
    class field is not a status vocabulary: `unavailable` is a grounding
    status, and the shared taxonomy has no such class. The backend fault
    is `transport`, exactly like every sibling path."""
    grounding = _grounding("extra oversized backend answer")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    import httpx2

    class _Response:
        def __init__(self, body):
            self.status_code = 200
            self.request = None
            self._body = body

        def iter_bytes(self):
            for index in range(0, len(self._body), 1024):
                yield self._body[index:index + 1024]

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class _Client:
        def __init__(self, body):
            self._body = body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def stream(self, method, url, json=None, headers=None):
            return _Response(self._body)

    # The body is SYNTACTICALLY VALID JSON that is merely too large: a
    # body of `x` bytes would fall through to the JSON DECODE and produce
    # the same `transport` class, so the cap could be deleted entirely and
    # this test would still pass. With a VALID oversized answer, dropping
    # the cap would let the answer through and the locate would SUCCEED.
    oversized = json.dumps(
        {"found": True, "point": [240, 135], "image_size": [480, 270],
         "padding": "p" * (grounding.MAX_RESPONSE_BYTES + 64)}
    ).encode("ascii")
    assert len(oversized) > grounding.MAX_RESPONSE_BYTES, len(oversized)

    monkeypatch.setattr(
        httpx2, "Client",
        lambda *a, **k: _Client(oversized))

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert answer["error_class"] == "transport", answer
    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert locate_rows, rows
    assert locate_rows[-1]["error_class"] == "transport", locate_rows[-1]


def test_the_grounding_audit_row_records_the_elapsed_time(
        monkeypatch, tmp_path):
    """O8: the row says how long the deadline-bounded exchange took.

    The grounding row is the grounding CALL's row, and it always recorded
    `duration_ms: 0` - so an operator could not tell a nearly-spent budget
    from a call that never touched the backend. The other direct
    `log_operation` callers in this repository (the console commit-guard
    row, the session-invalidate row) are one-shot auxiliary rows; this one
    records the exchange."""
    grounding = _grounding("extra grounding row duration")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    # A FAKE CLOCK, so the expected duration is EXACT rather than a
    # threshold. A threshold would also be satisfied by a hardcoded value
    # ("always 50 ms"), which is why the two durations below differ: the
    # row must carry the time THIS call actually took.
    clock = {"t": 1000.0}

    def fake_monotonic():
        return clock["t"]

    def slow_post(url, payload, headers, timeout_s):
        # Each sample advances the fake clock by exactly 250 ms.
        clock["t"] += 0.250
        body = {"found": True, "point": [240, 135], "image_size": [480, 270]}
        return {**body, "choices": [{"message": {"content": json.dumps(body)}}]}

    monkeypatch.setattr(grounding.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(grounding, "_post_json", slow_post)

    grounding.locate(cfg, "vm-a", _TARGET)

    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert locate_rows, rows
    duration = locate_rows[-1].get("duration_ms")
    # EXACTLY the elapsed time of THIS call: the configured 3 samples, each
    # advancing the fake clock by 250 ms. A hardcoded constant would not
    # satisfy this, and a threshold would not either.
    assert duration == 750, locate_rows[-1]


def test_a_grounding_failure_leaves_the_wire_as_a_failure(
        monkeypatch, tmp_path):
    """O5/O7: a grounding failure is delivered as the repository's failure.

    The grounding module answers in BAND - a dict carrying its own status
    vocabulary - and the server wrapper returned that dict as a plain tool
    result. The MCP layer then delivered it with `is_error` unset, so a
    `not_found`, an `unavailable` and a click that never happened all
    reached the caller as successes. Every other tool in this repository
    delivers its failures through `errors.failure_result`, which is the
    only mechanism by which a failure is visible at the protocol level.

    The SDK's field is `is_error`; the wire name `isError` is a pydantic
    alias, and reading `result.isError` off the model silently yields the
    default `False`."""
    import asyncio
    import importlib

    cfg_path = tmp_path / "cfg.json"
    cfg_path.write_text(json.dumps({
        "allowed_vm_patterns": ["*"],
        "grounder": {"base_url": "http://127.0.0.1:9/v1",
                     "model": "f06-fixture-model", "api_key_env": _KEY_ENV,
                     "coord_format": "qwen25vl", "timeout_s": 5, "samples": 3},
    }), encoding="utf-8")

    import hyperv_mcp.server as server_module
    mod = importlib.reload(server_module)
    try:
        mod.bootstrap({"HYPERV_MCP_CONFIG": str(cfg_path)})
        grounding = _grounding("extra grounding failure wire shape")

        # The backend reports the target ABSENT: a negative visual result.
        def fake_post(url, payload, headers, timeout_s):
            body = {"found": False}
            return {**body,
                    "choices": [{"message": {"content": json.dumps(body)}}]}

        monkeypatch.setattr(grounding, "_post_json", fake_post)

        from PIL import Image

        from hyperv_mcp import console as cm

        def fake_info(cfg, vm_name="", vm_id=""):
            return {"ok": True, "vm_id": "", "vm_name": vm_name,
                    "head_horizontal": 1920, "head_vertical": 1080,
                    "head_resolution": [1920, 1080], "boot_epoch": 1700000000}

        def fake_shot(cfg, vm_name="", width=0, height=0, save_path="",
                      vm_id="", **kw):
            w, h = width or 1920, height or 1080
            meta = {"ok": True, "vm_id": _GUIDS["vm-a"],
                    "vm_name": vm_id or vm_name, "width": w, "height": h,
                    "frame_hash": "a" * 64, "boot_epoch": 999,
                    "used_fallback": False, "head_resolution": [1920, 1080],
                    "content_rect": [0, 0, w, h],
                    "captured_at": "2026-11-30T00:00:00Z"}
            return cm.Frame.from_image(Image.new("RGB", (w, h)), "image/png"), meta

        monkeypatch.setattr(cm, "get_display_info", fake_info)
        monkeypatch.setattr(cm, "screenshot", fake_shot)

        result = asyncio.run(mod.get_mcp().call_tool(
            "hyperv_console_locate",
            {"vm_name": "vm-a", "target": _TARGET}))

        assert result.is_error is True, (
            "a grounding failure must leave the wire as a failure")
        payload = None
        for item in getattr(result, "content", []) or []:
            text = getattr(item, "text", None)
            if text:
                payload = json.loads(text)
        assert payload is not None, result
        assert payload.get("ok") is False, payload
        assert payload.get("status") == "not_found", payload
        # The shared retry guidance every other failure carries.
        assert "retryable" in payload, payload
        assert "retry_after_ms" in payload, payload
    finally:
        importlib.reload(sys.modules["hyperv_mcp.server"])


def test_the_low_confidence_row_also_records_the_elapsed_time(
        monkeypatch, tmp_path):
    """O8: EVERY grounding row carries the elapsed time.

    The low-confidence consensus is a terminal outcome like any other: the
    backend answered, but its samples did not agree. That branch has its own
    audit call, and a row that recorded a measured duration everywhere else
    but a hardcoded zero here would leave the one outcome an operator most
    wants to time (a slow, indecisive backend) without a timing."""
    grounding = _grounding("extra low confidence row duration")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    # Two samples: the strict-majority rule then needs BOTH to agree.
    cfg = _cfg(audit=str(audit), samples=2)
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})

    # Two samples that DISAGREE -> low_confidence, each one slow enough that
    # the elapsed time is measurable.
    calls = {"n": 0}

    # A FAKE CLOCK with a DISTINCT exact total (2 samples x 125 ms = 250
    # ms), so this test cannot be satisfied by the same constant the
    # located-path test pins.
    clock = {"t": 5000.0}

    def fake_monotonic():
        return clock["t"]

    def slow_post(url, payload, headers, timeout_s):
        clock["t"] += 0.125
        calls["n"] += 1
        point = [240, 135] if calls["n"] % 2 else [60, 60]
        body = {"found": True, "point": point, "image_size": [480, 270]}
        return {**body,
                "choices": [{"message": {"content": json.dumps(body)}}]}

    monkeypatch.setattr(grounding.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(grounding, "_post_json", slow_post)

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "low_confidence", answer
    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert locate_rows, rows
    duration = locate_rows[-1].get("duration_ms")
    assert duration == 250, locate_rows[-1]


def test_a_timed_out_backend_does_not_keep_its_socket_open(monkeypatch):
    """O8: the budget bounds the WHOLE exchange, and the abandoned worker
    is RELEASED rather than left holding its socket.

    The aggregate deadline is checked between BODY chunks, so a backend that
    dribbles one HEADER byte at a time was never bounded by it: the worker
    stayed alive holding its socket for as long as the backend kept talking
    (measured at 12+ seconds against a 1-second budget). The caller now
    closes the open client when the join times out, which closes the socket
    and lets the worker end.

    The server here dribbles the STATUS LINE and then one header byte every
    50 ms - the shape that escaped the old deadline check entirely."""
    import socket
    import threading

    grounding = _grounding("extra timed out backend releases its socket")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=_dribble, args=(conn,),
                             daemon=True).start()

    def _dribble(conn):
        try:
            conn.recv(65536)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
            while not stop.is_set():
                conn.sendall(b"x")
                time.sleep(0.05)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    # The workers this file's OTHER tests abandon are named the same, so
    # only the workers that appear DURING this call are this call's.
    before = {t.ident for t in threading.enumerate()
              if t.name == "grounding-backend"}
    try:
        with pytest.raises(grounding.GrounderError) as caught:
            grounding._post_json(f"http://127.0.0.1:{port}/v1", {"x": 1}, {}, 1.0)
        assert caught.value.status == "timeout", caught.value

        # The worker must END, not linger holding its socket.
        deadline = time.monotonic() + 10.0
        alive = False
        while time.monotonic() < deadline:
            mine = [t for t in threading.enumerate()
                    if t.name == "grounding-backend" and t.ident not in before]
            if not mine:
                alive = False
                break
            alive = True
            time.sleep(0.02)
        assert alive is False, (
            "the abandoned grounding worker is still alive: it kept its "
            "socket open past the aggregate budget")
    finally:
        stop.set()
        try:
            listener.close()
        except OSError:
            pass


def test_a_release_before_the_client_exists_still_closes_the_exchange(
        monkeypatch):
    """O8: the release is a two-sided handshake, so the budget holds even
    when the caller gives up BEFORE the client exists.

    The worker publishes its client AFTER the transport import and the
    client construction, and a cold import measured 301 ms - longer than a
    small remaining budget. When the caller gave up in that window, the
    release had nothing to close, and the worker went on to open the
    exchange against a backend that keeps talking: the very leak the
    release exists to prevent.

    The client constructor is therefore made SLOWER than the budget here,
    so the caller gives up while the client is still being built."""
    import socket
    import threading

    import httpx2

    grounding = _grounding("extra release before the client exists")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    port = listener.getsockname()[1]
    stop = threading.Event()
    connections = []

    def serve():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            connections.append(conn)
            threading.Thread(target=_dribble, args=(conn,),
                             daemon=True).start()

    def _dribble(conn):
        try:
            conn.recv(65536)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
            while not stop.is_set():
                conn.sendall(b"x")
                time.sleep(0.05)
        except OSError:
            pass

    real_client = httpx2.Client

    class _SlowClient(real_client):
        def __init__(self, *a, **k):
            # The construction alone outlasts the budget.
            time.sleep(1.3)
            super().__init__(*a, **k)

    monkeypatch.setattr(httpx2, "Client", _SlowClient)
    threading.Thread(target=serve, daemon=True).start()

    before = {t.ident for t in threading.enumerate()
              if t.name == "grounding-backend"}
    try:
        with pytest.raises(grounding.GrounderError) as caught:
            grounding._post_json(f"http://127.0.0.1:{port}/v1", {"x": 1}, {}, 1.0)
        assert caught.value.status == "timeout", caught.value

        # The worker must not open the exchange at all: no connection may
        # reach the backend, and the worker must end.
        deadline = time.monotonic() + 10.0
        alive = False
        while time.monotonic() < deadline:
            mine = [t for t in threading.enumerate()
                    if t.name == "grounding-backend" and t.ident not in before]
            if not mine:
                alive = False
                break
            alive = True
            time.sleep(0.02)
        assert alive is False, (
            "the abandoned grounding worker opened its exchange after the "
            "caller gave up")
        assert connections == [], (
            "the released exchange still reached the backend")
    finally:
        stop.set()
        for conn in connections:
            try:
                conn.close()
            except OSError:
                pass
        try:
            listener.close()
        except OSError:
            pass


def test_a_release_during_the_connect_closes_the_socket(
        monkeypatch):
    """O8: a release that lands while the TCP connect is IN FLIGHT must
    still close the socket.

    Closing the client is not enough on its own: while the connect is in
    flight the client holds no connection yet, so the close reaches
    nothing and the connect finishes onto a socket nobody can close. The
    release therefore happens at the network backend, which records every
    stream it opens.

    The connect is slowed here so it STRADDLES the budget: the caller
    gives up while the connect is still running."""
    import socket
    import threading

    import httpcore2

    grounding = _grounding("extra release during the connect")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    port = listener.getsockname()[1]
    stop = threading.Event()
    connections = []

    def serve():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            connections.append(conn)
            threading.Thread(target=_hold, args=(conn,), daemon=True).start()

    def _hold(conn):
        try:
            conn.recv(65536)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
            while not stop.is_set():
                conn.sendall(b"x")
                time.sleep(0.05)
        except OSError:
            pass

    real_connect = httpcore2.SyncBackend.connect_tcp

    def slow_connect(self, host, port=None, timeout=None, local_address=None,
                     socket_options=None, **extra):
        # The connect takes longer than the whole budget.
        #
        # The second parameter is named `port` because that is how the
        # network backend is actually called (`connect_tcp(**kwargs)` with
        # `host`, `port`, `timeout` and `socket_options`). A patch whose
        # parameter were named differently would raise a TypeError instead
        # of slowing the connect, and the test would then fail for a reason
        # that has nothing to do with the release.
        time.sleep(1.2)
        return real_connect(self, host, port, timeout=timeout,
                            local_address=local_address,
                            socket_options=socket_options)

    monkeypatch.setattr(httpcore2.SyncBackend, "connect_tcp", slow_connect)
    threading.Thread(target=serve, daemon=True).start()

    before = {t.ident for t in threading.enumerate()
              if t.name == "grounding-backend"}
    try:
        with pytest.raises(grounding.GrounderError) as caught:
            grounding._post_json(f"http://127.0.0.1:{port}/v1", {"x": 1}, {}, 1.0)
        assert caught.value.status == "timeout", caught.value

        # The worker must END, and the socket it opened must be closed.
        deadline = time.monotonic() + 10.0
        alive = False
        while time.monotonic() < deadline:
            mine = [t for t in threading.enumerate()
                    if t.name == "grounding-backend" and t.ident not in before]
            if not mine:
                alive = False
                break
            alive = True
            time.sleep(0.02)
        assert alive is False, (
            "the abandoned grounding worker was still alive: it kept its "
            "socket open past the aggregate budget")
        assert connections, "the connect never reached the backend"
        for conn in connections:
            conn.settimeout(2.0)
            try:
                data = conn.recv(1)
            except OSError:
                # The peer aborted the connection: that IS a closed socket.
                continue
            assert data == b"", (
                "the released exchange's socket was still open")
    finally:
        stop.set()
        for conn in connections:
            try:
                conn.close()
            except OSError:
                pass
        try:
            listener.close()
        except OSError:
            pass


def test_a_transport_without_the_release_seam_is_refused_not_used(
        monkeypatch, tmp_path):
    """O8: the release handshake is REQUIRED, not best-effort.

    The release reaches the socket through the transport's network backend.
    If a transport does not expose one, the handshake cannot be armed, and
    the exchange would go out UNBOUNDED — the exact leak the release exists
    to prevent. The module used to swallow that and continue, so the
    guarantee silently disappeared with the seam.

    The backend is therefore refused: the module answers `unavailable` with
    the shared transport class, and the answer is never decoded. The fake
    backend below carries a VALID answer, so a module that merely continued
    would LOCATE the target — the test discriminates the refusal."""
    grounding = _grounding("extra transport without the release seam")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    import httpx2

    body = {"found": True, "point": [240, 135], "image_size": [480, 270]}

    class _Response:
        def __init__(self):
            self.status_code = 200
            self.request = None

        def iter_bytes(self):
            yield json.dumps(body).encode("ascii")

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class _Client:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def stream(self, method, url, json=None, headers=None):
            return _Response()

    class _NoSeamTransport:
        """A transport whose pool exposes no network backend."""

        def __init__(self, *a, **k):
            self._pool = object()

    monkeypatch.setattr(httpx2, "HTTPTransport", _NoSeamTransport)
    monkeypatch.setattr(httpx2, "Client", lambda *a, **k: _Client())

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", answer
    assert answer["error_class"] == "transport", answer
    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert locate_rows, rows
    assert locate_rows[-1]["error_class"] == "transport", locate_rows[-1]


def test_the_mutating_map_docstrings_name_the_optional_scope_table():
    """FB-006: a docstring must not go stale when the code it describes moves.

    This PR added `server.OPTIONAL_TOOL_SCOPES` and made the mutating
    predicate consult it, so the statement "`TOOL_SCOPES` is the
    authoritative mutating map" became false IN THIS PR. Both docstrings
    that made it now name the optional table.

    The check parses every docstring in the two modules and requires that
    each one that talks about the mutating map also names the optional
    table, and that each module names it at least once."""
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    for rel in ("src/hyperv_mcp/evidencejournal.py", "src/hyperv_mcp/server.py"):
        text = (root / rel).read_text(encoding="utf-8")
        tree = ast.parse(text)
        docs = [ast.get_docstring(tree)]
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                 ast.ClassDef)):
                docs.append(ast.get_docstring(node))
        docs = [d for d in docs if d]
        assert docs, rel
        for doc in docs:
            if "mutating map" in doc:
                assert "OPTIONAL_TOOL_SCOPES" in doc, (rel, doc)
        assert any("OPTIONAL_TOOL_SCOPES" in d for d in docs), rel


# A self-signed certificate for 127.0.0.1, used only by the TLS-window
# regression below. It is a TEST fixture: the key is public in this file
# and the server binds to the loopback interface only.
_TLS_CERT = """-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUBov8HqqZRsT/smwAcwKjtKIxNuIwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTIwMTA4NDkwNVoXDTI2MTIw
MzA4NDkwNVowFDESMBAGA1UEAwwJMTI3LjAuMC4xMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEApW18x9NwRjv8w+0olOHaylxqDeCoSj1oxpuydunBu9UV
OxMzfp6oyaumF3g4OMG5RJpdTpzdt3rzxpm6lmXVVhrvNZ13isYZ25Q8bngL0M4V
Jjh0Nv2ua3RymN6VQ8wxDOccdAVOXIFRYXYNxMzpZ9hMHrauN6SJN1/+ahyD4miY
QBYR5QWmyuMKLUPnanUdsU973fdN3S3cRGDp2PuLzVE3a0HzOkgtlnt93c1yOBPp
bphVwafnvdDg52cmxHe4qBTT1wikysoB9eoNYUF9JRM8luq3dWJ2IL3iDkhfTlFH
CxSp3okZ9jmBjrhKzL12zVUCoYliTXnOPP8uBbGn1wIDAQABo1MwUTAdBgNVHQ4E
FgQU/nIUDZVSBT9CiDRyBlj6rUWkcUIwHwYDVR0jBBgwFoAU/nIUDZVSBT9CiDRy
Blj6rUWkcUIwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAkIeH
2uon5Z5WYgju2XYlslugIe9/yBKGiirDJUUXwJEokYRfs64sUwHe5A2sR/vcYFI4
n1AvOBGeMJRUV0mMCyHt85QIvZytPyWK+WuVBD2nlvw94iOtIm3NwmAwH86dllqa
z4YBwLPpzqQ7RChmQ8Oh0cnxjrwmBh4MTDe6UPv9boGGKss2bNcGj07r07O0WUSg
8tWbPUPbPIlBConbcAih8QztB9H9nYMEHCKfJdYYxLpQG8Oj92p3cS6sHIgG5pj8
YKfdFGlwKrOZarrJ+1S5GcHE1PBzpuCPY1b2t4lXJdHjMN+/s4DkLcizsS67hrZk
lZ++afAP4KOEkrktZQ==
-----END CERTIFICATE-----
"""

_TLS_KEY = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQClbXzH03BGO/zD
7SiU4drKXGoN4KhKPWjGm7J26cG71RU7EzN+nqjJq6YXeDg4wblEml1OnN23evPG
mbqWZdVWGu81nXeKxhnblDxueAvQzhUmOHQ2/a5rdHKY3pVDzDEM5xx0BU5cgVFh
dg3EzOln2Ewetq43pIk3X/5qHIPiaJhAFhHlBabK4wotQ+dqdR2xT3vd903dLdxE
YOnY+4vNUTdrQfM6SC2We33dzXI4E+lumFXBp+e90ODnZybEd7ioFNPXCKTKygH1
6g1hQX0lEzyW6rd1YnYgveIOSF9OUUcLFKneiRn2OYGOuErMvXbNVQKhiWJNec48
/y4FsafXAgMBAAECggEAASVDc8d2jmie76UQ9Ar7rrgPcfN9fC91rh5o5iLomQo4
4JUESnBYfzZa6uxbCKWVc1tVob7mAtMX+hGZda4p2TP24RpV4sD2xTWpv3gXA4X8
e9cbPZWUeMuweXeHysA7Z2P4Ufixb2Q5MeFqkf4l8Ev9UZ8hO2MTzNgzf6edOtr3
Yk0QeG7qmBMrkTAqfjYoi1sstM8+UM8HDQSQJXiKoDf6hmj6kG9uhZztFO8JQ/YO
7OUkz+rbV4L3qmoMzLVvFJny+O+z6K1QHS6+LNgYB7qqIYAApsTaunEKTxcvGIZ9
WqqYWEbTZhkyXel/14urUvmSQoo2yTj732yeLeBPjQKBgQDUExJSYjJ62tGXDLh6
5w75jVmHacSN5LSYh32k+VBUBPnH2AyxsAVhc3sLn0F+wg0wKL66rh1BhemFxphV
LTWCkECltS5t/BuU2ePIqmbGKEW4xLoNlBymI8uKO6IUOId/pDI7XPENX5P4pciX
AQk1PeYBJd8yQjS4rW6HSCN7rQKBgQDHsQoU+Jgdjv2gbYErDfvy9oXC0s39hTT+
5N+amGTvVs7KRGwUpl+W/l2ZJrHR/loVht5gqL2NeRGoARj4FatwFG15sKegvCEl
qVBugFzOl0B6m95o84ITsv6Ef+vaPorDdZRMu8lOuRiIkQPFogyz5Nt1nx9tYHt2
6sOMa3yiEwKBgGLBNsjyPTuEZhEGtWlV6109+zDZidPhak+U2GdYSZW2c3IiI1ci
9n54vhWdZWxXhLimYJqhtbHrX+ERp6ISWVahQdloU2SX/2gDRtUMtKsV2dG+mjz0
eZrMFF4cgs8Tu9Uuas3F6+IkXc1ttcjLjLQkTNTAA/1tYwuUh2GrsApJAoGBAKfp
SuP1YNtB+Cwkx/8vBBL5jeITJhiuILDQPOEekYjbAoj73bHDcA9kFcoIym8cJB2D
yYuXd8P08I7HVXqNphlZY/B2RY2Xg3vKkhJIp0Ej15kBZZP0ZgUwdmltsyFRg5b1
UFzxbkVeyK1U2sodB/dgUdTmlyN+hHKq1wFFBIi3AoGADgPkemXQuzEJRVNYkzrE
VjoZs6OXHOMbpTacUIzee4rwFYyJ59pj1tE7mLnLdlCw8DbudQz1GvWsbtDX8bnV
uK5qvLD43nGKGECuf7hJQVe6SQN8wNcgZ7WrUCPMGjwdHekIp67yuG97AQscaF8Q
Y3PAwETHah3vG6WBIqQxOZg=
-----END PRIVATE KEY-----
"""


def test_a_release_during_the_tls_handshake_closes_the_socket(
        monkeypatch, tmp_path):
    """O8: the release must reach the socket the TLS handshake creates.

    The TLS handshake DETACHES the socket it is given and returns a NEW
    stream wrapping the TLS socket, so a release that only knows the raw
    TCP stream closes a socket that is no longer the one: closing the
    recorded raw stream is a no-op on a detached socket, and closing the
    client is a no-op too while the client holds no connection. The
    exchange then runs on a socket nobody can close, and the worker
    outlives the budget — the same defect class as the connect window,
    one step later. HTTPS is the normal setup for an external endpoint
    that receives an API key.

    The backend here trickles the handshake's response so the client's
    handshake is still in flight when the caller's budget expires (a
    silent server would hit the socket's own read timeout instead)."""
    import socket
    import ssl
    import threading

    grounding = _grounding("extra release during the tls handshake")

    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    cert.write_text(_TLS_CERT, encoding="ascii")
    key.write_text(_TLS_KEY, encoding="ascii")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    server_port = server.getsockname()[1]
    stop = threading.Event()

    # The server records that it accepted and entered the handshake, and
    # that the peer side observed the client socket close. Together these
    # make the choreography observable: the first proves the handshake
    # window really opened, the second proves the release reached the
    # socket once the budget expired.
    accepted: list[bool] = []
    close_seen: list[bool] = []

    def serve():
        try:
            conn, _ = server.accept()
        except OSError:
            return
        accepted.append(True)
        try:
            tls = context.wrap_socket(conn, server_side=True)
        except OSError:
            close_seen.append(True)
            return
        try:
            tls.recv(65536)
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
            while not stop.is_set():
                tls.sendall(b"X-a: b\r\n")
                time.sleep(0.1)
        except OSError:
            pass
        finally:
            close_seen.append(True)
            try:
                tls.close()
            except OSError:
                pass

    # The RELAY is what makes the window: the client's handshake response
    # arrives in small pieces with a gap between them, so the client's
    # socket read never times out and the handshake stays in flight.
    relay = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    relay.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    relay.bind(("127.0.0.1", 0))
    relay.listen(4)
    relay_port = relay.getsockname()[1]

    def pump(source, sink, chunk, delay):
        try:
            while True:
                data = source.recv(chunk)
                if not data:
                    break
                sink.sendall(data)
                if delay:
                    time.sleep(delay)
        except OSError:
            pass
        for sock in (source, sink):
            try:
                sock.close()
            except OSError:
                pass

    def relay_main():
        try:
            client, _ = relay.accept()
        except OSError:
            return
        try:
            upstream = socket.create_connection(("127.0.0.1", server_port))
        except OSError:
            return
        threading.Thread(target=pump, args=(client, upstream, 65536, 0),
                         daemon=True).start()
        threading.Thread(target=pump, args=(upstream, client, 64, 0.12),
                         daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    threading.Thread(target=relay_main, daemon=True).start()

    import httpx2

    real_init = httpx2.HTTPTransport.__init__

    def _init(self, *args, **kwargs):
        # The certificate above is self-signed; the certificate check is
        # not what this regression is about.
        kwargs.setdefault("verify", False)
        real_init(self, *args, **kwargs)

    # The METHOD is patched, not the class: the module builds the
    # transport itself, so replacing the class would break the call.
    monkeypatch.setattr(httpx2.HTTPTransport, "__init__", _init)

    # The handshake's own timeout must sit WELL ABOVE the caller's budget,
    # or the two 1.0 s clocks race and the handshake can expire first under
    # load, turning the timeout branch into a fast-fail branch. Forcing a
    # 5 s client timeout makes the budget the governing clock deterministically.
    real_client = httpx2.Client

    def _client_wide_timeout(*args, **kwargs):
        kwargs["timeout"] = httpx2.Timeout(5.0)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx2, "Client", _client_wide_timeout)

    before = {t.ident for t in threading.enumerate()
              if t.name == "grounding-backend"}
    try:
        # The choreography must open the handshake window and then let the
        # budget govern: the server accepted and entered the handshake, the
        # client's handshake is still in flight at the deadline, the release
        # closes the socket, and the worker ends. The fast-fail branch is
        # pinned separately by the deterministic check below.
        raised: BaseException | None = None
        try:
            grounding._post_json(f"https://127.0.0.1:{relay_port}/v1",
                                 {"x": 1}, {}, 1.0)
        except BaseException as exc:  # noqa: BLE001 - classified below
            raised = exc
        assert raised is not None, "the seam answered; the budget never governed"
        assert accepted, "the server never accepted: the handshake window never opened"
        assert isinstance(raised, grounding.GrounderError), raised
        assert raised.status == grounding.STATUS_TIMEOUT, (
            f"the budget did not govern the in-flight handshake: {raised!r}")

        # The worker must END: the release has to reach the socket the
        # handshake created, not the one it detached.
        deadline = time.monotonic() + 15.0
        alive = False
        while time.monotonic() < deadline:
            mine = [t for t in threading.enumerate()
                    if t.name == "grounding-backend" and t.ident not in before]
            if not mine:
                alive = False
                break
            alive = True
            time.sleep(0.05)
        assert alive is False, (
            "the abandoned grounding worker was still alive: the release "
            "did not reach the socket the TLS handshake created")
        # Corroborating: the peer observes the client socket close. The
        # release-dependent assertion is the worker-ended loop above (with
        # _release a no-op the worker outlives the wait); this close check
        # simply confirms the close the release caused reached the peer.
        close_deadline = time.monotonic() + 2.0
        while not close_seen and time.monotonic() < close_deadline:
            time.sleep(0.05)
        assert close_seen, (
            "the peer side never observed the client socket close within the "
            "release window: the release did not reach the socket the "
            "handshake created")
    finally:
        stop.set()
        for sock in (server, relay):
            try:
                sock.close()
            except OSError:
                pass


def test_the_release_reaches_the_socket_the_tls_handshake_creates():
    """O8: the release must reach the socket the TLS handshake creates.

    httpcore2's TLS handshake DETACHES the socket it is given and returns
    a NEW stream wrapping the TLS socket. A release that only knows the
    raw TCP stream therefore closes a socket that is no longer the one:
    the raw socket is inert after the detach, and the client holds no
    connection yet, so closing the client is a no-op too. The exchange
    then runs on a socket nobody can close.

    The seam is therefore pinned here directly: the backend's stream is
    given a `start_tls` with httpcore2's shape (a different stream comes
    back), the caller gives up while the handshake is in flight, and the
    upgraded socket must be closed and the request refused."""
    grounding = _grounding("extra release reaches the tls stream")

    class _Stream:
        """A stream with httpcore2's detach-and-upgrade shape."""

        def __init__(self):
            self.closed = False
            self.upgraded = None

        def close(self):
            self.closed = True

        def read(self, max_bytes, timeout=None):
            return b""

        def write(self, buffer, timeout=None):
            return None

        def get_extra_info(self, info):
            return None

        def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            # The handshake detaches this socket and returns a NEW one.
            self.upgraded = _Stream()
            return self.upgraded

    class _Backend:
        def __init__(self):
            self.raw = _Stream()

        def connect_tcp(self, host, port, timeout=None, local_address=None,
                        socket_options=None):
            return self.raw

    outcome = {}
    backend = grounding._ReleasingBackend(_Backend(), outcome)
    stream = backend.connect_tcp("127.0.0.1", 443)

    # The caller gives up while the handshake is in flight.
    outcome["released"] = True

    with pytest.raises(grounding.GrounderError) as caught:
        stream.start_tls(object(), "backend.invalid", 1.0)
    assert caught.value.status == "timeout", caught.value

    upgraded = backend._inner.raw.upgraded
    assert upgraded is not None, "the handshake never ran"
    assert upgraded.closed is True, (
        "the upgraded socket was not closed: the release reached the raw "
        "stream, which the handshake had already detached")


def test_a_backend_that_closes_during_the_tls_handshake_window_surfaces_a_classified_grounder_error(
        monkeypatch, tmp_path):
    """O8b: a backend that closes the connection inside the TLS-handshake
    window must surface a classified GrounderError, never the raw httpx2
    exception the worker caught.

    The fast-fail branch is the race the handshake test above tolerates:
    the peer closes before the handshake completes, the worker finishes
    with a transport error WELL INSIDE the budget, and the seam must
    classify it like every other backend fault instead of leaking it. At
    base the seam re-raised the raw exception; this check is red there and
    green at head."""
    import socket
    import ssl
    import threading

    grounding = _grounding("extra fast-fail classified grounder error")

    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    cert.write_text(_TLS_CERT, encoding="ascii")
    key.write_text(_TLS_KEY, encoding="ascii")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    server_port = server.getsockname()[1]

    accepted: list[bool] = []

    def serve():
        try:
            conn, _ = server.accept()
        except OSError:
            return
        accepted.append(True)
        # Fast fail: close before any TLS handshake byte reaches the client.
        try:
            conn.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()

    import httpx2

    real_init = httpx2.HTTPTransport.__init__

    def _init(self, *args, **kwargs):
        kwargs.setdefault("verify", False)
        real_init(self, *args, **kwargs)

    monkeypatch.setattr(httpx2.HTTPTransport, "__init__", _init)

    before = {t.ident for t in threading.enumerate()
              if t.name == "grounding-backend"}
    # The fast-fail fault lands in milliseconds, but the aggregate budget is
    # the clock that decides UNAVAILABLE vs TIMEOUT. Give it generous headroom
    # so a loaded runner cannot turn the in-budget classification into a
    # timeout; the assertion still pins the fast-fail branch.
    with pytest.raises(grounding.GrounderError) as caught:
        grounding._post_json(f"https://127.0.0.1:{server_port}/v1",
                             {"x": 1}, {}, 5.0)
    assert caught.value.status == grounding.STATUS_UNAVAILABLE, caught.value
    assert accepted, "the server never accepted: the fast-fail window never opened"

    deadline = time.monotonic() + 15.0
    alive = False
    while time.monotonic() < deadline:
        mine = [t for t in threading.enumerate()
                if t.name == "grounding-backend" and t.ident not in before]
        if not mine:
            alive = False
            break
        alive = True
        time.sleep(0.05)
    assert alive is False, (
        "the abandoned grounding worker was still alive after the fast fail")
    server.close()


def test_release_during_the_tls_handshake():
    """AC1 (#186): a release armed WHILE the TLS handshake is in flight closes
    the handshake socket by the release, not by the handshake's own timeout.

    The handshake detaches the socket and the worker that runs it OWNS the TLS
    socket. This check asserts the OBSERVABLE OUTCOME of the release — the peer
    observes the connection closed, and the worker terminates in the same short
    window with a release-driven refusal (not a successful upgrade and not its
    own handshake timeout) — not the close mechanism, so it does not by itself
    pin WHO closes the descriptor. It runs a real loopback TLS client against a
    silent peer that has received the ClientHello and then says nothing, so the
    client's handshake is genuinely in flight with a handshake timeout (30 s)
    far longer than the observation window (5 s). The fixture fails at base (the
    release reaches nothing live). It does NOT isolate the cancel channel: the
    sticky released/cancelled flag wakes the worker even with the cancel byte
    suppressed, so the sticky-flag wake path has its own dedicated test below
    (the one that suppresses the cancel byte). RED at base, GREEN at the fix."""
    import socket
    import ssl

    grounding = _grounding("extra release during the tls handshake")

    peer_closed = threading.Event()
    client_hello = threading.Event()
    # Resource handles are declared up front so the finally block can clean up
    # on EVERY failure path, not only the success path (C6/R1-B).
    server = None
    server_thread = None
    raw = None
    worker = None
    outcome = None
    conn_holder = []
    conn_lock = threading.Lock()
    port = None

    def serve():
        try:
            conn, _ = server.accept()
        except OSError:
            return
        # Publish the accepted connection under the lock so cleanup's drain and
        # this append are serialized (R1).
        with conn_lock:
            conn_holder.append(conn)
        try:
            conn.settimeout(10.0)
            if conn.recv(65536):
                client_hello.set()
            # Stay silent: the client's handshake never completes. Watch for
            # the client side closing the connection (EOF or reset).
            while not peer_closed.is_set():
                try:
                    more = conn.recv(65536)
                except OSError:
                    peer_closed.set()
                    break
                if not more:
                    peer_closed.set()
                    break
                time.sleep(0.05)
        except OSError:
            peer_closed.set()
        finally:
            try:
                conn.close()
            except OSError:
                pass

    class _Inner:
        """The minimal stream shape the seam needs: it exposes the raw socket
        so the handshake can be driven nonblocking, and it has httpcore2's
        blocking start_tls shape for the base path."""

        def __init__(self, sock):
            self._sock = sock
            self.closed = False

        def close(self):
            self.closed = True
            try:
                self._sock.close()
            except OSError:
                pass

        def read(self, max_bytes, timeout=None):
            return self._sock.recv(max_bytes)

        def write(self, buffer, timeout=None):
            self._sock.sendall(buffer)

        def get_extra_info(self, info):
            return self._sock if info == "socket" else None

        def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            # httpcore2's blocking shape, used only on the base path.
            self._sock.settimeout(timeout)
            return ssl_context.wrap_socket(self._sock,
                                           server_hostname=server_hostname)

    class _Backend:
        def __init__(self, sock):
            self._sock = sock

        def connect_tcp(self, host, port, timeout=None, local_address=None,
                        socket_options=None):
            return _Inner(self._sock)

    result = {}

    def run():
        try:
            stream.start_tls(context, "localhost", 30.0)
            result["returned"] = True
        except BaseException as exc:  # noqa: BLE001 - classified below
            result["error"] = exc

    try:
        # A silent TLS peer: accept, read the ClientHello, then say nothing.
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        # Bound accept() so a blocked accept self-terminates even if the
        # cleanup wake connection fails (R1 backstop, independent of the wake).
        server.settimeout(5.0)
        port = server.getsockname()[1]

        server_thread = threading.Thread(target=serve, daemon=True)
        server_thread.start()

        raw = socket.create_connection(("127.0.0.1", port), timeout=10.0)

        outcome = {}
        backend = grounding._ReleasingBackend(_Backend(raw), outcome)
        stream = backend.connect_tcp("127.0.0.1", port)

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        assert client_hello.wait(5.0), "the peer never received the ClientHello"

        # The caller gives up WHILE the handshake is in flight.
        grounding._release(outcome)

        # DISCRIMINATING 1: the peer must observe the connection closed by the
        # release, well before the 30 s handshake timeout or fixture cleanup.
        assert peer_closed.wait(5.0), (
            "the release did not close the handshake socket: the peer still "
            "sees an open connection, so the socket outlives the budget until "
            "the handshake's own timeout")

        # DISCRIMINATING 2: the worker must terminate in the same short window
        # with a release-driven refusal — not a successful upgrade, not its own
        # handshake timeout.
        worker.join(5.0)
        assert not worker.is_alive(), (
            "the abandoned worker outlived the release: the handshake was "
            "ended by its own timeout, not by the release")
        assert "error" in result and not result.get("returned"), (
            "the handshake was not refused by the release")
        assert isinstance(result["error"], grounding.GrounderError), \
            result["error"]
        assert result["error"].status == "timeout", result["error"]
    finally:
        peer_closed.set()
        # Actively wake the worker on EVERY path (including an early failure
        # before the mid-test release): the release re-arms the sticky flags,
        # sends the cancel byte and closes the recorded streams, so a handshake
        # still in flight cannot outlive the test (R1).
        if outcome is not None:
            grounding._release(outcome)
        if server is not None:
            # Explicitly wake a blocked accept() so the server thread can exit
            # on every path: a best-effort connection is accepted by serve()
            # and immediately closed, ending its peer loop (peer_closed is
            # already set). Closing the listener alone is not a portable
            # guarantee that a blocked accept() returns (R1).
            if port is not None:
                try:
                    wake = socket.create_connection(("127.0.0.1", port),
                                                    timeout=0.5)
                    wake.close()
                except OSError:
                    pass
            server.close()
        # Reclaim accepted connections under the lock (R1 handoff). serve()
        # also closes its own connection in its finally; this drain is the
        # backup that unblocks a recv-blocked peer.
        def _drain():
            with conn_lock:
                conns = list(conn_holder)
                conn_holder.clear()
            for c in conns:
                try:
                    c.close()
                except OSError:
                    pass

        _drain()
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass
        # Join AND record both threads' liveness before raising, so a worker
        # that fails to stop cannot skip the server-thread check (R1).
        worker_alive = None
        server_alive = None
        if worker is not None and worker.ident is not None:
            worker.join(5.0)
            worker_alive = worker.is_alive()
        if server_thread is not None and server_thread.ident is not None:
            server_thread.join(6.0)
            server_alive = server_thread.is_alive()
        # serve() has exited by now, so any connection it published during the
        # joins is reclaimed by a second drain (R1 ownership handoff).
        _drain()
        assert worker_alive is not True, "the handshake worker outlived cleanup"
        assert server_alive is not True, "the server thread outlived cleanup"


def test_a_successful_tls_upgrade_returns_a_usable_network_stream(tmp_path):
    """PC-11 regression: after a successful deferred handshake the seam must
    hand back the same NetworkStream shape httpcore2's start_tls returns, so the
    HTTP/1.1 driver's timeout-bearing read/write and get_extra_info all work.

    A real loopback TLS server completes the handshake and serves one response;
    the client drives a full request over the upgraded stream. If start_tls
    returned a bare SSLSocket instead, the timeout-bearing write/read below would
    raise TypeError and get_extra_info would be absent."""
    import socket
    import ssl

    # C14: the private httpcore2._backends.sync import is DELIBERATE — this test
    # pins the REAL production NetworkStream type the seam must return, so it
    # imports the concrete production class rather than a fake. The drift risk
    # (httpcore2 renaming/moving the private module) is accepted and would fail
    # this test loudly, which is the point: a silent type change must be caught.
    from httpcore2._backends.sync import SyncStream

    grounding = _grounding("extra successful tls upgrade stream")

    cert = _TLS_CERT
    key = _TLS_KEY
    server = None
    server_thread = None
    raw = None
    upgraded = None
    conn_lock = threading.Lock()
    conn_holder = []
    port = None
    try:
        context_server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # C8: the PEM dir is the pytest tmp_path fixture, never a TEMP fallback
        # that could land in the checkout when TEMP is unset.
        cert_path = tmp_path / "cert.pem"
        key_path = tmp_path / "key.pem"
        cert_path.write_text(cert, encoding="ascii")
        key_path.write_text(key, encoding="ascii")
        context_server.load_cert_chain(str(cert_path), str(key_path))

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        # Bounded accept so a blocked accept() cannot outlive cleanup (R1).
        server.settimeout(5.0)

        def serve():
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn_lock:
                conn_holder.append(conn)
            try:
                tls = context_server.wrap_socket(conn, server_side=True)
                tls.settimeout(10.0)
                tls.recv(65536)
                tls.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                    b"Content-Type: application/json\r\n\r\n{}")
                tls.close()
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

        server_thread = threading.Thread(target=serve, daemon=True)
        server_thread.start()

        raw = socket.create_connection(("127.0.0.1", port), timeout=10.0)

        class _Backend:
            def connect_tcp(self, host, port, timeout=None, local_address=None,
                            socket_options=None):
                # The production inner stream is a real httpcore2 SyncStream,
                # so the seam's deferred path returns SyncStream(tls) — the
                # actual production NetworkStream type, not a fake.
                return SyncStream(raw)

        outcome = {}
        backend = grounding._ReleasingBackend(_Backend(), outcome)
        stream = backend.connect_tcp("127.0.0.1", port)

        context_client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context_client.check_hostname = False
        context_client.verify_mode = ssl.CERT_NONE

        upgraded = stream.start_tls(context_client, "localhost", 10.0)

        # The upgraded stream must be the production httpcore2 SyncStream, with
        # timeout-bearing write/read and get_extra_info working after upgrade.
        assert isinstance(upgraded, SyncStream), type(upgraded)
        assert upgraded.get_extra_info("socket") is not None
        upgraded.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", timeout=5.0)
        response = upgraded.read(65536, timeout=5.0)
        assert b"200 OK" in response, response
    finally:
        if upgraded is not None:
            try:
                upgraded.close()
            except OSError:
                pass
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass
        # Wake a blocked accept() and close the listener (R1).
        if server is not None:
            if port is not None:
                try:
                    wake = socket.create_connection(("127.0.0.1", port),
                                                    timeout=0.5)
                    wake.close()
                except OSError:
                    pass
            server.close()
        # Reclaim the accepted connection under the lock (R1).
        def _drain():
            with conn_lock:
                conns = list(conn_holder)
                conn_holder.clear()
            for c in conns:
                try:
                    c.close()
                except OSError:
                    pass

        _drain()
        if server_thread is not None and server_thread.ident is not None:
            server_thread.join(6.0)
            assert not server_thread.is_alive(), (
                "the successful-upgrade server thread outlived cleanup: the "
                "accept/handshake thread was not bounded or unblocked")
        _drain()


def test_start_tls_falls_back_when_context_lacks_wrap_socket():
    """PC-8: isolate the wrap-is-None arm of the fallback. With a PRESENT raw
    socket but a context that lacks wrap_socket, start_tls must defer to the
    inner stream's own start_tls instead of taking the deferred path."""
    import socket

    grounding = _grounding("extra fallback no wrap_socket")
    a, b = socket.socketpair()

    class _FakeInner:
        def __init__(self, sock):
            self._sock = sock
            self.called = False

        def get_extra_info(self, info):
            return self._sock if info == "socket" else None

        def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            self.called = True
            return "upgraded"

        def close(self):
            pass

    inner = _FakeInner(a)
    outcome = {}
    stream = grounding._RecordingStream(inner, outcome)

    class _NoWrap:
        pass  # a context without wrap_socket

    try:
        result = stream.start_tls(_NoWrap(), "host", 1.0)
        assert inner.called, (
            "fallback to inner.start_tls was not taken when wrap_socket is "
            "absent")
        assert result == "upgraded"
        assert "cancel_read" not in outcome and "cancel_write" not in outcome
    finally:
        # C13: the socketpair is closed on EVERY path, so a failed assertion
        # does not retain the descriptors (production closes them in finally).
        a.close()
        b.close()


def test_wait_ready_reports_write_terminal_event():
    """R4 regression: a socket reporting a terminal poll event (POLLERR or
    POLLHUP) WITHOUT POLLOUT/POLLIN must still be reported actionable on BOTH
    the write and the read mask, so the handshake advances or fails promptly
    instead of spinning. Each terminal bit is injected independently, so a
    mutation removing POLLERR or POLLHUP from either mask makes this fail."""
    import select as _select
    import socket as _socket

    grounding = _grounding("extra wait ready write terminal event")
    if not hasattr(grounding, "_wait_ready"):
        import pytest
        pytest.skip("_wait_ready exists only in the fix; base has no poll path")
    a, b = _socket.socketpair()
    # select.poll and the POLL* constants are POSIX-only; install a fake poll
    # plus the constants so _wait_ready takes the poll path on every platform,
    # then restore whatever was there before.
    poll_constants = {"POLLIN": 0x001, "POLLOUT": 0x004, "POLLERR": 0x008,
                      "POLLHUP": 0x010, "POLLNVAL": 0x020}
    saved = {}
    for name, value in poll_constants.items():
        saved[name] = getattr(_select, name, None)
        if not hasattr(_select, name):
            setattr(_select, name, value)
    real_poll = getattr(_select, "poll", None)

    # Inject each terminal bit independently so a mutation dropping POLLERR or
    # POLLHUP from either mask is caught. The earlier fixture returned only
    # POLLERR, so a dropped POLLHUP was invisible (C17).
    current = {"terminal": _select.POLLERR}

    class _FakePoll:
        def register(self, fd, events):
            pass

        def poll(self, timeout):
            # Terminal event on the write-interest socket, no POLLOUT/POLLIN.
            return [(a.fileno(), current["terminal"])]

    _select.poll = _FakePoll
    try:
        for terminal in (_select.POLLERR, _select.POLLHUP):
            current["terminal"] = terminal
            ready_r, ready_w = grounding._wait_ready([a], [a], 0.1)
            assert a in ready_w, (
                f"write-interest terminal event {terminal:#05x} not actionable")
            # C17: the READ mask must treat the same terminal event as
            # actionable too.
            assert a in ready_r, (
                f"read-interest terminal event {terminal:#05x} not actionable")
    finally:
        if real_poll is not None:
            _select.poll = real_poll
        else:
            try:
                del _select.poll
            except AttributeError:
                pass
        for name, original in saved.items():
            if original is None:
                try:
                    delattr(_select, name)
                except AttributeError:
                    pass
            else:
                setattr(_select, name, original)
        a.close()
        b.close()


def test_start_tls_falls_back_when_raw_socket_is_none():
    """C18: isolate the raw-is-None arm of the start_tls fallback. With a
    context that HAS wrap_socket but a stream whose get_extra_info('socket')
    is None, start_tls must defer to the inner stream's own start_tls instead
    of the deferred path — no socketpair, no cancel channel, no TLS socket.
    The sibling fallback test covers the wrap-is-None arm; this pins the other
    arm of the same `raw is None or wrap is None` guard in isolation."""
    grounding = _grounding("extra fallback no raw socket")

    class _FakeInner:
        def __init__(self):
            self.called = False

        def get_extra_info(self, info):
            return None  # no raw socket to drive nonblocking

        def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            self.called = True
            return "upgraded"

        def close(self):
            pass

    class _HasWrap:
        def wrap_socket(self, sock, **kwargs):
            return object()

    inner = _FakeInner()
    outcome = {}
    stream = grounding._RecordingStream(inner, outcome)

    result = stream.start_tls(_HasWrap(), "host", 1.0)
    assert inner.called, (
        "fallback to inner.start_tls was not taken when the raw socket is None")
    assert result == "upgraded"
    assert "cancel_read" not in outcome and "cancel_write" not in outcome


def test_release_wakes_the_handshake_worker_without_the_cancel_byte():
    """C16/C9: isolate the cancel channel. With the cancel-byte send SUPPRESSED
    (only the sticky released/cancelled flags set), the handshake worker must
    still wake and terminate with the release-driven refusal — the sticky flag
    checked at the top of the handshake loop is sufficient on its own. If that
    flag check were removed, the worker would spin to its own 30 s handshake
    timeout and this 5 s window would expire with the worker still alive. C1
    does NOT pin this: it passes with the cancel byte suppressed too."""
    import socket
    import ssl

    grounding = _grounding("extra cancel channel isolation")

    real_release = grounding._release

    def release_no_cancel(outcome):
        # _release WITHOUT the cancel-byte send: sticky flags + stream/client
        # close only. The cancel channel is never signalled.
        outcome["released"] = True
        outcome["cancelled"] = True
        for stream in list(outcome.get("streams") or ()):
            try:
                stream.close()
            except Exception:  # noqa: BLE001 - a failed close is not fatal
                pass
        client = outcome.get("client")
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001 - a failed close is not fatal
                pass

    server = None
    server_thread = None
    raw = None
    worker = None
    outcome = None
    conn_holder = []
    conn_lock = threading.Lock()
    port = None
    peer_closed = threading.Event()
    client_hello = threading.Event()

    def serve():
        try:
            conn, _ = server.accept()
        except OSError:
            return
        # Publish the accepted connection under the lock so cleanup's drain and
        # this append are serialized (R1).
        with conn_lock:
            conn_holder.append(conn)
        try:
            conn.settimeout(10.0)
            if conn.recv(65536):
                client_hello.set()
            while not peer_closed.is_set():
                try:
                    more = conn.recv(65536)
                except OSError:
                    peer_closed.set()
                    break
                if not more:
                    peer_closed.set()
                    break
                time.sleep(0.05)
        except OSError:
            peer_closed.set()
        finally:
            try:
                conn.close()
            except OSError:
                pass

    class _Inner:
        def __init__(self, sock):
            self._sock = sock

        def close(self):
            try:
                self._sock.close()
            except OSError:
                pass

        def read(self, max_bytes, timeout=None):
            return self._sock.recv(max_bytes)

        def write(self, buffer, timeout=None):
            self._sock.sendall(buffer)

        def get_extra_info(self, info):
            return self._sock if info == "socket" else None

        def start_tls(self, ssl_context, server_hostname=None, timeout=None):
            self._sock.settimeout(timeout)
            return ssl_context.wrap_socket(self._sock,
                                           server_hostname=server_hostname)

    class _Backend:
        def __init__(self, sock):
            self._sock = sock

        def connect_tcp(self, host, port, timeout=None, local_address=None,
                        socket_options=None):
            return _Inner(self._sock)

    result = {}

    def run():
        try:
            stream.start_tls(context, "localhost", 30.0)
            result["returned"] = True
        except BaseException as exc:  # noqa: BLE001 - classified below
            result["error"] = exc

    grounding._release = release_no_cancel
    try:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        # Bound accept() so a blocked accept self-terminates even if the
        # cleanup wake connection fails (R1 backstop, independent of the wake).
        server.settimeout(5.0)
        port = server.getsockname()[1]
        server_thread = threading.Thread(target=serve, daemon=True)
        server_thread.start()
        raw = socket.create_connection(("127.0.0.1", port), timeout=10.0)
        outcome = {}
        backend = grounding._ReleasingBackend(_Backend(raw), outcome)
        stream = backend.connect_tcp("127.0.0.1", port)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        assert client_hello.wait(5.0), "the peer never received the ClientHello"

        # Release WITHOUT the cancel byte: only the sticky flags are set.
        grounding._release(outcome)

        worker.join(5.0)
        assert not worker.is_alive(), (
            "the worker did not wake on the sticky flag alone: the cancel "
            "channel is load-bearing, or the flag check was removed")
        assert "error" in result and not result.get("returned"), (
            "the handshake was not refused by the release")
        assert isinstance(result["error"], grounding.GrounderError), \
            result["error"]
        assert result["error"].status == "timeout", result["error"]
    finally:
        grounding._release = real_release
        peer_closed.set()
        # Actively wake the worker on EVERY path with the REAL release (cancel
        # byte included), so even the no-sticky-check mutant cannot leave the
        # worker sitting in its 30 s handshake after cleanup returns (R1).
        if outcome is not None:
            grounding._release(outcome)
        if server is not None:
            # Explicitly wake a blocked accept() so the server thread can exit
            # on every path: a best-effort connection is accepted by serve()
            # and immediately closed, ending its peer loop (peer_closed is
            # already set). Closing the listener alone is not a portable
            # guarantee that a blocked accept() returns (R1).
            if port is not None:
                try:
                    wake = socket.create_connection(("127.0.0.1", port),
                                                    timeout=0.5)
                    wake.close()
                except OSError:
                    pass
            server.close()
        # Reclaim accepted connections under the lock (R1 handoff). serve()
        # also closes its own connection in its finally; this drain is the
        # backup that unblocks a recv-blocked peer.
        def _drain():
            with conn_lock:
                conns = list(conn_holder)
                conn_holder.clear()
            for c in conns:
                try:
                    c.close()
                except OSError:
                    pass

        _drain()
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass
        # Join AND record both threads' liveness before raising, so a worker
        # that fails to stop cannot skip the server-thread check (R1).
        worker_alive = None
        server_alive = None
        if worker is not None and worker.ident is not None:
            worker.join(5.0)
            worker_alive = worker.is_alive()
        if server_thread is not None and server_thread.ident is not None:
            server_thread.join(6.0)
            server_alive = server_thread.is_alive()
        # serve() has exited by now, so any connection it published during the
        # joins is reclaimed by a second drain (R1 ownership handoff).
        _drain()
        assert worker_alive is not True, "the handshake worker outlived cleanup"
        assert server_alive is not True, "the server thread outlived cleanup"
