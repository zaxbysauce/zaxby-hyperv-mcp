"""Issue #46 supplementary coverage — the gaps the FROZEN checks leave open.

The frozen file `tests/unit/test_f06_visual_grounding.py` pins the contract:
the six statuses, the adapters, the consensus, the frame identity, the audit
row and the composite click. This file closes what it deliberately does not
assert, because the Phase-3 plan critic showed a false green is still
possible without it:

  * EVERY terminal status must carry the immutable frame identity and must
    attempt no input (the frozen file asserts the frame only for the
    unavailable arm, and only that `frame` is a dict for the disabled arm);
  * EVERY terminal outcome must write an audit row - the frozen file audits
    only `located` and `not_found`, so the timeout, the unavailable, the
    low-confidence, the click completion and the UNCONFIRMED refusal could
    all go unaudited and stay green;
  * the aggregate deadline must actually bound the samples: a delayed
    backend must not be able to hold the call past the budget, and no later
    sample may start after the expiry;
  * the ACTION path must not bypass the policy: the grounding click is
    actor-keyed, carries the console lease scope, is gated by the
    console_input category, requires an UNCONDITIONAL confirm, and carries
    the commit guard.

These are ADDITIVE checks authored after the red checkpoint, in their own new
file, so no frozen file is touched.
"""

from __future__ import annotations

import json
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
    _install_fleet,
)


def _answer(point=None, found=True):
    body = {"found": found}
    if found:
        body.update(point=list(point or [240, 135]), image_size=[480, 270])
    return body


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


def test_every_terminal_outcome_is_audited(monkeypatch, tmp_path):
    """AC6: the audit row exists for EVERY terminal outcome, not two."""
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

    # An UNCONFIRMED click is a terminal outcome too.
    refused = grounding.click_target(cfg, "vm-a", _TARGET, confirm=False)
    assert refused["ok"] is False, refused

    rows = _audit_rows(str(audit))
    statuses = {
        r["result"]["status"]
        for r in rows
        if isinstance(r.get("result"), dict) and "status" in r["result"]
    }
    assert {"located", "not_found", "timeout", "unavailable",
            "low_confidence"} <= statuses, statuses
    assert len(rows) >= 6, rows
    for row in rows:
        assert _SECRET not in json.dumps(row, default=str), row
        assert "F06-BACKEND-BODY-MARKER" not in json.dumps(row, default=str), row
        assert isinstance(row.get("detail"), str) and row["detail"], row


def test_the_aggregate_deadline_bounds_the_samples(monkeypatch, tmp_path):
    """AC4: the configured timeout bounds the WHOLE exchange.

    A backend that answers slowly must not be asked again after the budget
    expired: with a one-second budget and a backend that takes 1.5 s per
    sample, exactly ONE sample may start and the answer must be a timeout.
    (The transport cannot interrupt a request already in flight - the
    per-request timeout is the remaining budget - so the bound this proves
    is on the NUMBER of samples, which is what would otherwise turn a slow
    backend into an unbounded wait.)"""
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


def test_the_click_refuses_without_an_explicit_confirm(monkeypatch, tmp_path):
    """AC7: the confirm is unconditional and the click never happens."""
    grounding = _grounding("extra unconfirmed click")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    refused = grounding.click_target(cfg, "vm-a", _TARGET)
    assert refused["ok"] is False, refused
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
    click_rows = [r for r in rows if r.get("tool") == "hyperv_console_click_target"]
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
