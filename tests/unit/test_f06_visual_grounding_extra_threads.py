"""Second-round regressions for PR #172 - the adjudicated fixes FB-010..FB-017.

The frozen file `tests/unit/test_f06_visual_grounding.py` pins the grounding
CONTRACT; the additive file `tests/unit/test_f06_visual_grounding_extra.py`
pins the gaps that file leaves open. This file carries the regressions for
the second review round's findings, each of which is a defect the frozen
file cannot see because the frozen file never drives the shape at issue:

  * FB-015 the grounding TARGET had no length bound before the capture and
    before the egress;
  * FB-016 the region was COERCED into four integers, so a bool or a
    fractional float searched a rectangle the caller did not ask for;
  * FB-012 a `grounder.base_url` with no host, or with a query or a
    fragment, passed validation and produced an unusable request;
  * FB-014 the structured audit `result` bypassed the redaction filter, so a
    secret could reach the log through a nested value;
  * FB-017 the fallback post-click capture was not pinned to the VM that
    supplied the clicked frame;
  * FB-011 a DETACHED grounding result dropped its image, because the
    detached runner persists the TEXT blocks only;
  * FB-010 the grounding click's call row carried the scope `call`, not the
    `console` this PR declares for it.

Every CHECK here is DISCRIMINATING: each one fails against the pre-fix
implementation and passes against the fixed one. Each refusal is paired
with the case that must keep WORKING (an all-integer region, a normal
base_url, a target at the limit, the clicked VM's own frame), so a bound
that is too tight is caught as loudly as a bound that is missing. The
fixture helpers come from the frozen file (`_cfg`, `_grounding`,
`_install_fleet`, `_install_backend`, `_answer`, `_audit_rows`) so the
frozen surface stays the single source of truth for the fixture shape.
"""

from __future__ import annotations

import asyncio
import base64
import importlib
import io
import json

import pytest
from test_f06_visual_grounding import (
    _GUIDS,
    _KEY_ENV,
    _SECRET,
    _TARGET,
    _answer,
    _audit_rows,
    _cfg,
    _grounding,
    _install_backend,
    _install_fleet,
)

#: The second VM the identity tests use: a capture that resolves to it is
#: NOT this action's evidence.
_OTHER_VM = "22222222-2222-2222-2222-222222222222"

#: The grounding server's own fixture model name.
_MODEL = "f06-thread-model"


# ---------------------------------------------------------------------------
# the fixture helpers
# ---------------------------------------------------------------------------

def _count_captures(monkeypatch):
    """Count the captures the installed fleet performs.

    The frozen fleet records clicks and inputs but not captures, and two of
    the findings here are about what must NOT happen (no capture before a
    refusal), so the capture count is observed separately.
    """
    from hyperv_mcp import console as cm

    calls = {"n": 0}
    real = cm.screenshot

    def counted(*args, **kwargs):
        calls["n"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(cm, "screenshot", counted)
    return calls


def _install_fleet_by_id(monkeypatch, vms, hashes, **kwargs):
    """The frozen fleet, with a capture that resolves a GUID as well.

    The frozen file's fake looks the VM up by `vm_id or vm_name`, so it can
    only answer a NAME. The fallback post-click capture now captures by the
    clicked frame's canonical `vm_id` (FB-017), which is what the production
    capture does, so the fake has to resolve a GUID to its VM the same way.
    """
    from hyperv_mcp import console as cm

    state = _install_fleet(monkeypatch, vms, hashes=hashes, **kwargs)
    by_id = {guid: name for name, guid in vms.items()}
    real = cm.screenshot

    def fake_shot(cfg, vm_name="", width=0, height=0, save_path="",
                  vm_id="", **rest):
        name = by_id.get(vm_id) or vm_name
        return real(cfg, name, width=width, height=height,
                    save_path=save_path, vm_id="", **rest)

    monkeypatch.setattr(cm, "screenshot", fake_shot)
    return state


def _target_limit(grounding) -> int:
    """The target length limit the module declares.

    The pre-fix module declares none, so the control cases fall back to the
    historical bound: they then hold in BOTH states and pin that the bound
    does not narrow the ordinary case.
    """
    return int(getattr(grounding, "MAX_TARGET_CHARS", 1024))


def _png_bytes(size=(4, 4), color="red") -> bytes:
    """A small PNG, as the bytes the image travels in."""
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


def _metadata(result, label: str) -> dict:
    """The metadata sidecar the grounding wrapper delivers."""
    from conftest import content_blocks

    blocks = content_blocks(result)
    texts = [b for b in blocks if getattr(b, "type", "") == "text"]
    assert texts, f"{label}: the wrapper must deliver a metadata text block"
    payload = json.loads(texts[-1].text)
    assert isinstance(payload, dict), f"{label}: the metadata must be an object"
    return payload


def _image_blocks(result, label: str) -> list:
    """The image content blocks the wrapper delivers."""
    from conftest import content_blocks

    blocks = [b for b in content_blocks(result)
              if getattr(b, "type", "") == "image"]
    assert blocks, f"{label}: the wrapper must deliver the image as content"
    return blocks


def _boot_grounding_server(tmp_path, audit: str = "", **block):
    """Bootstrap a server whose surface publishes the grounding tools."""
    import hyperv_mcp.server as server_module

    grounder = {"base_url": "http://127.0.0.1:9/v1", "model": _MODEL,
                "api_key_env": _KEY_ENV, "coord_format": "qwen25vl",
                "timeout_s": 5, "samples": 3}
    grounder.update(block)
    doc = {"allowed_vm_patterns": ["*"], "unrestricted": True,
           "destructive": {"console_input": True}, "grounder": grounder}
    if audit:
        doc["audit_log_path"] = audit
    path = tmp_path / "grounding-server.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    mod = importlib.reload(server_module)
    mod.bootstrap({"HYPERV_MCP_CONFIG": str(path)})
    return mod


# ---------------------------------------------------------------------------
# FB-016 - the region must be FOUR INTEGERS
# ---------------------------------------------------------------------------

_BAD_REGIONS = [
    ("a-boolean", [True, 0, 100, 100]),
    ("a-fractional-float", [10.7, 0, 100, 100]),
    ("a-string", ["10", 0, 100, 100]),
]


@pytest.mark.parametrize("label,region", _BAD_REGIONS,
                         ids=[item[0] for item in _BAD_REGIONS])
def test_the_region_must_be_four_integers(monkeypatch, tmp_path, label,
                                          region):
    """FB-016: a bool, a float and a string are NOT integers.

    The pre-fix implementation coerced every corner with `int(v)`, so
    `True` became 1, `10.7` became 10 and `"10"` became 10: the search
    covered a rectangle the caller did not ask for, and the answer pointed
    into it. A region that is not four INTEGERS is the CALLER's mistake, so
    it is the repository's shared invalid-input fault - and nothing leaves
    the host."""
    grounding = _grounding("extra region integers")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    from hyperv_mcp import errors

    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    captures = _count_captures(monkeypatch)
    backend = _install_backend(monkeypatch, grounding, [_answer()])

    with pytest.raises(ValueError) as caught:
        grounding.locate(cfg, "vm-a", _TARGET, region=region)

    envelope = errors.envelope(caught.value)
    assert envelope["error_class"] == "invalid", (label, envelope)
    assert captures["n"] == 0, (label, captures)
    assert backend["calls"] == 0, (label, backend)


def test_a_region_of_four_integers_still_works(monkeypatch, tmp_path):
    """FB-016: the refusal is about the TYPE, not about regions.

    A region of four plain integers is the normal case, and it must still
    search exactly that rectangle and report it back."""
    grounding = _grounding("extra region integers ok")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    backend = _install_backend(monkeypatch, grounding, [_answer()])

    answer = grounding.locate(cfg, "vm-a", _TARGET, region=[100, 200, 700, 600])

    assert answer["status"] == "located", answer
    assert answer["region"] == [100, 200, 700, 600], answer
    assert backend["calls"] == 3, backend


# ---------------------------------------------------------------------------
# FB-015 - the target is BOUNDED
# ---------------------------------------------------------------------------

def test_an_oversized_target_is_refused_before_the_capture(monkeypatch,
                                                            tmp_path):
    """FB-015: the target's LENGTH is the caller's mistake.

    The target is interpolated into the request the backend receives, so an
    unbounded target let a caller put an arbitrary amount of text into the
    prompt and into the egress. The limit is enforced BEFORE the capture and
    BEFORE the request: a refused target costs no frame and no round trip,
    and it is the shared invalid-input fault rather than a grounding
    status."""
    grounding = _grounding("extra bounded target")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    from hyperv_mcp import errors

    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    captures = _count_captures(monkeypatch)
    backend = _install_backend(monkeypatch, grounding, [_answer()])

    oversized = "T" * (_target_limit(grounding) + 1)
    with pytest.raises(ValueError) as caught:
        grounding.locate(cfg, "vm-a", oversized)

    envelope = errors.envelope(caught.value)
    assert envelope["error_class"] == "invalid", envelope
    assert captures["n"] == 0, ("a refused target must cost no capture",
                                captures)
    assert backend["calls"] == 0, ("a refused target must cost no backend "
                                   "round trip", backend)


def test_a_target_at_the_limit_still_works(monkeypatch, tmp_path):
    """FB-015: the limit is a BOUND, not a ban.

    A target of exactly the limit is a legal target: it is located, and the
    backend is asked."""
    grounding = _grounding("extra bounded target ok")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    backend = _install_backend(monkeypatch, grounding, [_answer()])

    target = "T" * _target_limit(grounding)
    answer = grounding.locate(cfg, "vm-a", target)

    assert answer["status"] == "located", answer
    assert backend["calls"] == 3, backend


# ---------------------------------------------------------------------------
# FB-012 - the base_url must name a host and carry no query or fragment
# ---------------------------------------------------------------------------

_BAD_BASE_URLS = [
    ("no-host", "http://"),
    ("a-query", "https://example.test/v1?x=1"),
    ("a-fragment", "https://example.test/v1#frag"),
]


@pytest.mark.parametrize("label,base_url", _BAD_BASE_URLS,
                         ids=[item[0] for item in _BAD_BASE_URLS])
def test_the_base_url_must_name_a_host_and_carry_no_query(tmp_path, label,
                                                           base_url):
    """FB-012: the route is APPENDED to the base URL.

    `/chat/completions` is appended to `grounder.base_url`, so a URL without
    a host, or one carrying a query or a fragment, produces an unusable
    request. The refusal belongs at LOAD time: a misconfigured backend must
    fail loudly at startup, not at the first click."""
    from hyperv_mcp.config import Config, ConfigError

    path = tmp_path / "fb012-config.json"
    path.write_text(json.dumps({
        "allowed_vm_patterns": ["*"],
        "grounder": {"base_url": base_url, "model": _MODEL,
                     "api_key_env": _KEY_ENV, "coord_format": "qwen25vl",
                     "timeout_s": 5, "samples": 3},
    }), encoding="utf-8")

    with pytest.raises(ConfigError) as caught:
        Config.load({"HYPERV_MCP_CONFIG": str(path)})

    assert "base_url" in str(caught.value), (label, str(caught.value))


def test_a_normal_base_url_still_loads(tmp_path):
    """FB-012: the refusal is about the URL's SHAPE, not about URLs."""
    from hyperv_mcp.config import Config

    path = tmp_path / "fb012-ok.json"
    path.write_text(json.dumps({
        "allowed_vm_patterns": ["*"],
        "grounder": {"base_url": "https://example.test/v1", "model": _MODEL,
                     "api_key_env": _KEY_ENV, "coord_format": "qwen25vl",
                     "timeout_s": 5, "samples": 3},
    }), encoding="utf-8")

    cfg = Config.load({"HYPERV_MCP_CONFIG": str(path)})

    assert cfg.grounder is not None, cfg
    assert cfg.grounder.base_url == "https://example.test/v1", cfg.grounder


# ---------------------------------------------------------------------------
# FB-014 - the structured audit result is redacted RECURSIVELY
# ---------------------------------------------------------------------------

def test_the_audit_result_is_redacted_recursively(monkeypatch, tmp_path):
    """FB-014: a secret must not reach the log through a NESTED value.

    The `result` is a free-form structure - a status, a point, a frame
    identity, and (for a partial action) the text of an exception - so a
    secret can reach it nested inside a dict or a list. The redaction is
    applied recursively, or the filter covers only the top-level strings."""
    from hyperv_mcp import auditlog, credentials

    secret = "fb014-registered-secret"
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    auditlog.init(cfg)
    credentials.registry().register(secret)
    try:
        auditlog.log_operation(
            tool="fb014_probe",
            category="read",
            ok=True,
            detail="a plain detail",
            result={"outer": {"inner": [secret, "visible-text"]}},
        )
    finally:
        credentials.registry().unregister(secret)

    rows = _audit_rows(str(audit))
    assert rows, "the audit row must be written"
    blob = json.dumps(rows, default=str)
    assert secret not in blob, (
        "a registered secret must never reach the audit log, not even "
        f"nested inside the result: {blob}")
    assert "visible-text" in blob, (
        f"only the SECRET is redacted, the rest of the result survives: "
        f"{blob}")


# ---------------------------------------------------------------------------
# FB-017 - the fallback post-click capture is pinned to the CLICKED VM
# ---------------------------------------------------------------------------

def test_the_fallback_post_click_capture_is_pinned_to_the_clicked_vm(
        monkeypatch, tmp_path):
    """FB-017: the post-click evidence must belong to the clicked VM.

    The fallback capture (the one taken when the settle carries no frame) is
    the action's evidence, so it must be the frame of the VM that was
    CLICKED. The pre-fix implementation captured without that pin and
    reported whatever came back - another VM's frame - as this action's
    evidence. A frame that resolves to a different VM is refused, and the
    answer says the click happened but its evidence is missing."""
    grounding = _grounding("extra post-click vm pinning")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from PIL import Image

    from hyperv_mcp import auditlog
    from hyperv_mcp import console as cm
    auditlog.init(cfg)

    vms = {"vm-a": _GUIDS["vm-a"], "vm-b": _OTHER_VM}
    _install_fleet(monkeypatch, vms, hashes={"vm-a": ["a" * 64, "b" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    # The FIRST capture is the locate's own frame (vm-a). Every later
    # capture - the post-click fallback - resolves to the OTHER VM.
    calls = {"n": 0}

    def fake_shot(cfg, vm_name="", width=0, height=0, save_path="",
                  vm_id="", **kwargs):
        calls["n"] += 1
        key = "vm-a" if calls["n"] == 1 else "vm-b"
        w, h = width or 1920, height or 1080
        meta = {"ok": True, "vm_id": vms[key], "vm_name": key, "width": w,
                "height": h, "frame_hash": "b" * 64, "boot_epoch": 999,
                "used_fallback": False, "head_resolution": [1920, 1080],
                "content_rect": [0, 0, 1920, 1080],
                "captured_at": "2026-11-30T00:00:00Z"}
        return cm.Frame.from_image(Image.new("RGB", (w, h)), "image/png"), meta

    monkeypatch.setattr(cm, "screenshot", fake_shot)

    answer = grounding.click_target(cfg, "vm-a", _TARGET, confirm=True)

    assert answer["clicked"] is True, (
        "the click WAS dispatched; only its evidence is missing", answer)
    assert answer["ok"] is False, (
        "another VM's frame is not this action's evidence", answer)
    assert "different VM" in answer["final_frame_error"], answer
    assert "final_frame" not in answer, answer
    assert answer.get("final_frame_identity", {}).get("vm_id") != vms["vm-b"], (
        "the other VM's frame must never be reported as this action's "
        "evidence", answer)


def test_the_fallback_post_click_capture_of_the_clicked_vm_is_kept(
        monkeypatch, tmp_path):
    """FB-017: the pin refuses ANOTHER VM, not the clicked one.

    The capture of the VM that was clicked is the action's evidence and is
    reported as such - the pin must not refuse the right frame."""
    grounding = _grounding("extra post-click vm pinning ok")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    from hyperv_mcp import auditlog
    auditlog.init(cfg)

    vms = {"vm-a": _GUIDS["vm-a"], "vm-b": _OTHER_VM}
    fleet = _install_fleet_by_id(monkeypatch, vms,
                                 hashes={"vm-a": ["a" * 64, "b" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    answer = grounding.click_target(cfg, "vm-a", _TARGET, confirm=True)

    assert answer["clicked"] is True, answer
    assert answer["ok"] is True, answer
    assert answer["final_frame_identity"]["vm_id"] == vms["vm-a"], answer
    assert len(fleet["clicks"]) == 1, fleet


# ---------------------------------------------------------------------------
# FB-011 - a DETACHED grounding result keeps its image
# ---------------------------------------------------------------------------

def test_the_detached_locate_keeps_its_crop_in_the_metadata(monkeypatch,
                                                            tmp_path):
    """FB-011: the evidence must survive the DETACHED runner.

    The detached runner persists the TEXT blocks only, so an image that
    lived only in an image content block was lost from the stored result.
    The crop therefore travels as base64 in the metadata as well, and the
    base64 decodes to the very bytes the image content block carries."""
    grounding = _grounding("extra detached crop")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    crop = _png_bytes()
    mod = _boot_grounding_server(tmp_path)

    def fake_locate(cfg, vm_name="", target="", region=None, vm_id=""):
        return {"status": "located", "ok": True, "error_class": "",
                "frame_point": [10, 20], "point": [10, 20], "agreement": 1.0,
                "frame": {"vm_id": _GUIDS["vm-a"], "vm_name": "vm-a"},
                "backend": {"model": _MODEL, "coord_format": "qwen25vl"},
                "annotated_crop": crop}

    monkeypatch.setattr(grounding, "locate", fake_locate)

    from hyperv_mcp import operations

    # The ContextVar is RESET afterwards: a ContextVar set in a test
    # leaks into the next test on the same thread, and the synchronous
    # path must NOT see a detached operation.
    token = operations._current_op_id.set("op-detached-locate")
    try:
        result = asyncio.run(mod.get_mcp()._tool_manager.call_tool(
            "hyperv_console_locate", {"target": _TARGET, "vm_name": "vm-a"},
            context=None))
    finally:
        operations._current_op_id.reset(token)

    meta = _metadata(result, "the locate's metadata")
    assert "annotated_crop_png_b64" in meta, (
        "the metadata must carry the crop as base64, or a detached run "
        f"loses the image: {sorted(meta)}")
    assert base64.b64decode(meta["annotated_crop_png_b64"]) == crop, (
        "the base64 must decode to the very bytes the image carries")
    images = _image_blocks(result, "the locate's image")
    assert base64.b64decode(images[0].data) == crop, (
        "the image content block must still carry the crop")


def test_the_detached_click_keeps_its_final_frame_in_the_metadata(monkeypatch,
                                                                  tmp_path):
    """FB-011: the same reason for the composite click's post-click frame."""
    grounding = _grounding("extra detached final frame")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    from PIL import Image

    from hyperv_mcp import console as cm
    frame = cm.Frame.from_image(Image.new("RGB", (6, 6), "blue"), "image/png")
    mod = _boot_grounding_server(tmp_path)

    def fake_click(cfg, vm_name="", target="", region=None, vm_id="",
                   confirm=False):
        return {"status": "located", "ok": True, "error_class": "",
                "clicked": True, "click_ok": True, "before_hash": "a" * 64,
                "after_hash": "b" * 64, "stop_reason": "stable",
                "stable": True, "final_frame": frame,
                "frame": {"vm_id": _GUIDS["vm-a"], "vm_name": "vm-a"}}

    monkeypatch.setattr(grounding, "click_target", fake_click)

    from hyperv_mcp import operations

    # The ContextVar is RESET afterwards - see the note in the locate's
    # test.
    token = operations._current_op_id.set("op-detached-click")
    try:
        result = asyncio.run(mod.get_mcp()._tool_manager.call_tool(
            "hyperv_console_click_target",
            {"target": _TARGET, "confirm": True, "vm_name": "vm-a"},
            context=None))
    finally:
        operations._current_op_id.reset(token)

    meta = _metadata(result, "the click's metadata")
    assert "final_frame_png_b64" in meta, (
        "the metadata must carry the post-click frame as base64, or a "
        f"detached run loses the image: {sorted(meta)}")
    assert base64.b64decode(meta["final_frame_png_b64"]) == frame.encoded, (
        "the base64 must decode to the very bytes the image carries")
    images = _image_blocks(result, "the click's image")
    assert base64.b64decode(images[0].data) == frame.encoded, (
        "the image content block must still carry the post-click frame")


# ---------------------------------------------------------------------------
# FB-010 - the grounding click's call row carries the `console` scope
# ---------------------------------------------------------------------------

def test_the_grounding_click_runs_under_the_console_scope(monkeypatch,
                                                           tmp_path):
    """FB-010: the click's call row must carry the scope this PR declares.

    The vm_lock scope resolver reads the CURRENT tool name to decide the
    scope a call row carries, so a tool that declares a scope must be NAMED
    while it runs. The grounding click declares the `console` scope (it
    dispatches console input), so a console lease must exclude it - with the
    scope left at `call` it would not."""
    import hyperv_mcp.server as server_module
    from hyperv_mcp import vmlocks

    grounding = _grounding("extra grounding scope")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    mod = _boot_grounding_server(tmp_path, audit=str(audit))
    _install_fleet_by_id(monkeypatch, _GUIDS,
                         hashes={"vm-a": ["a" * 64, "b" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    seen: dict = {}
    real_click = grounding.click_target

    def spy(cfg, vm_name="", target="", **kwargs):
        seen["tool"] = vmlocks.current_tool()
        resolver = getattr(vmlocks, "_scope_for_tool", None)
        seen["scope"] = resolver() if resolver is not None else None
        return real_click(cfg, vm_name, target, **kwargs)

    monkeypatch.setattr(grounding, "click_target", spy)

    asyncio.run(mod.get_mcp()._tool_manager.call_tool(
        "hyperv_console_click_target",
        {"target": _TARGET, "confirm": True, "vm_name": "vm-a"},
        context=None))

    assert seen["tool"] == "hyperv_console_click_target", (
        "the grounding click must run under its own tool name, or the scope "
        f"resolver reads no name at all: {seen}")
    assert seen["scope"] == "console", (
        "the scope resolver must return the scope this PR declares for the "
        f"grounding click: {seen}")
    assert server_module.OPTIONAL_TOOL_SCOPES.get(
        "hyperv_console_click_target") == "console", (
        "the grounding click carries the console scope on the OPTIONAL "
        "table, because it exists only when the grounder is configured")
    assert server_module._tool_scope("hyperv_console_click_target") == "console"


def test_the_grounding_click_writes_exactly_one_audit_row(monkeypatch,
                                                           tmp_path):
    """FB-010: naming the tool must not DUPLICATE the row.

    The grounding module writes its own audit row (the bounded target and
    the structured result), so the wrapper's tool context is CONTEXT-ONLY:
    it names the tool and logs nothing. A second row for the same call
    would make the audit trail count one action twice."""
    grounding = _grounding("extra grounding scope rows")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    mod = _boot_grounding_server(tmp_path, audit=str(audit))
    _install_fleet_by_id(monkeypatch, _GUIDS,
                         hashes={"vm-a": ["a" * 64, "b" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    asyncio.run(mod.get_mcp()._tool_manager.call_tool(
        "hyperv_console_click_target",
        {"target": _TARGET, "confirm": True, "vm_name": "vm-a"},
        context=None))

    rows = _audit_rows(str(audit))
    click_rows = [r for r in rows
                  if r.get("tool") == "hyperv_console_click_target"]
    assert len(click_rows) == 1, (
        "the grounding module writes exactly one row for the click; the "
        f"wrapper must not add a second: {rows}")
    assert click_rows[0]["category"] == "console_input", click_rows[0]


def test_the_synchronous_result_carries_no_base64(monkeypatch, tmp_path):
    """FB-011, scoped: the base64 copy belongs to the DETACHED path only.

    The detached runner persists the TEXT blocks, so a detached grounding
    result needs the evidence in the metadata. The SYNCHRONOUS path already
    delivers the image as image content - and a frame's worth of base64
    there (about 126K characters for a 1024x768 PNG, more for a real
    desktop) would bloat every ordinary result and put the frame into the
    agent's context twice."""
    grounding = _grounding("extra synchronous result carries no base64")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    crop = _png_bytes()
    mod = _boot_grounding_server(tmp_path)

    def fake_locate(cfg, vm_name="", target="", region=None, vm_id=""):
        return {"status": "located", "ok": True, "error_class": "",
                "frame_point": [10, 20], "point": [10, 20], "agreement": 1.0,
                "frame": {"vm_id": _GUIDS["vm-a"], "vm_name": "vm-a"},
                "backend": {"model": _MODEL, "coord_format": "qwen25vl"},
                "annotated_crop": crop}

    monkeypatch.setattr(grounding, "locate", fake_locate)

    result = asyncio.run(mod.get_mcp()._tool_manager.call_tool(
        "hyperv_console_locate", {"target": _TARGET, "vm_name": "vm-a"},
        context=None))

    meta = _metadata(result, "the synchronous locate's metadata")
    assert "annotated_crop_png_b64" not in meta, (
        "the synchronous path already carries the image as image content: "
        f"the metadata must not repeat it as base64 ({sorted(meta)})")
    images = _image_blocks(result, "the synchronous locate's image")
    assert base64.b64decode(images[0].data) == crop, (
        "the image content block must still carry the crop")


def test_a_non_string_target_is_the_shared_invalid_fault(monkeypatch,
                                                         tmp_path):
    """A target that is not a string is the CALLER's mistake.

    The target is a string in the tool schema, so only a direct module
    caller can supply something else - but the invalid path AUDITS the row
    before it re-raises, and the row slices the target. A `None` target
    must therefore produce the shared invalid fault AND an audit row, not
    a TypeError from inside the audit path."""
    grounding = _grounding("extra non string target")
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    from hyperv_mcp import auditlog, errors

    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_answer()])

    with pytest.raises(ValueError) as caught:
        grounding.locate(cfg, "vm-a", None)
    assert errors.classify(caught.value) == "invalid", caught.value

    rows = _audit_rows(str(audit))
    locate_rows = [r for r in rows
                   if r.get("tool") == "hyperv_console_locate"]
    assert locate_rows, rows
    assert locate_rows[-1]["error_class"] == "invalid", locate_rows[-1]
