"""Issue #46 acceptance checks: the optional visual grounding backend.

Trace 171-46-uia-scope-and-visual-grounding, issue #46 (a FEATURE -- the
capability does not exist at the base commit f1f9db3). RED at base, GREEN
after the fix. This file is the frozen definition of "the grounding backend
works": the tool-schema gate, the coordinate adapters, the sample consensus,
the six closed statuses, the frame/identity binding, the audit row, the
composite click and the bounded region. AC8 (the offline eval on a recorded
labelled corpus) is NOT here: no such corpus exists on this host, so the
trace dispositions it NON-EXECUTABLE.

Every check is NEW-SURFACE: hyperv_mcp.grounding does not exist at base, so
each test imports it INSIDE its own body (the repository's established
pattern -- see tests/unit/test_f05_uia_helper.py) and fails at base with a
tagged AssertionError naming the check, never a collection error.

The mutations this file kills: an adapter that scales by the WRONG divisor --
AC3; a consensus that takes the first cluster, breaks a tie arbitrarily,
accepts a 2-of-8 minority or locates on a single sample -- AC3; a status that
collapses not_found into a failure class, or swallows a transport failure --
AC3/AC4; a locate that produces a point on a failure, or claims readiness --
AC4; an identity binding taken from a separate resolve -- AC5; an audit row
without the target or the result, or carrying the api key or the backend
body -- AC6; a click that dispatches a pre-mapped head point, drops the
observed hash or the guard, or clicks after a not-found answer -- AC7; a
region that is ignored, or a full frame sent to the backend -- AC9.

The frozen surface this file pins (where the issue leaves it open, it is
pinned HERE): config.grounder is None without the block; the module exposes
locate(...)/click_target(...) and the single seam _post_json(url, payload,
headers, timeout_s); the seam's decoded answer carries the model's
{"found": true, "point": [x, y], "image_size": [w, h]} (or {"found": false})
at the top level or in the completion's message content; the answer carries
"status", "ok" (true only for located), a "frame" block and `detail`/`result`.
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import importlib
import io
import json
import os
import sys
import time

import pytest

_HEAD = (1920, 1080)
_LETTERBOX = [0, 0, 1920, 1000]
_MODEL = (480, 270)
_FRAME_POINT = (960, 540)
_TARGET = "Next button"
_SECRET = "f06-fixture-secret"
_KEY_ENV = "F06_TEST_GROUNDER_KEY"
_MODEL_NAME = "f06-fixture-model"
_MARK = "F06-BACKEND-BODY-MARKER"
_GUIDS = {"vm-a": "11111111-1111-1111-1111-111111111111"}

def _grounding(tag: str):
    """Import hyperv_mcp.grounding (absent at base) with a tagged failure."""
    try:
        from hyperv_mcp import grounding
    except Exception as exc:  # pragma: no cover - the base-commit path
        raise AssertionError(f"{tag}: hyperv_mcp.grounding must exist ({exc!r})") from exc
    return grounding

def _cfg(audit: str = "", **block):
    """A Config carrying a grounder block (plus the policy the click needs)."""
    from hyperv_mcp.config import Config
    cfg_block = {"base_url": "http://127.0.0.1:9/v1", "model": _MODEL_NAME,
                 "api_key_env": _KEY_ENV, "coord_format": "qwen25vl",
                 "timeout_s": 5, "samples": 3}
    cfg_block.update(block)
    data = {"allowed_vm_patterns": ["*"], "destructive": {"console_input": True},
            "grounder": cfg_block}
    if audit:
        data["audit_log_path"] = audit
    return Config.from_dict(data)

def _answer(found=True, point=None, image_size=None):
    """The model's answer in the grammar the endpoint contract freezes."""
    body = {"found": found, "backend_note": _MARK}
    if found:
        body.update(point=list(point or _MODEL), image_size=list(image_size or _MODEL))
    return body

def _install_backend(monkeypatch, grounding, answers, delays=None):
    """Replace the HTTP seam with a fake backend; "timeout"/"unavailable" raise."""
    import httpx2

    state = {"calls": 0, "payloads": [], "headers": []}

    def fake_post(url, payload, headers, timeout_s):
        index = state["calls"]
        state["calls"] += 1
        state["payloads"].append(payload)
        state["headers"].append(headers)
        if delays:
            time.sleep(delays[index % len(delays)])
        spec = answers[min(index, len(answers) - 1)]
        if spec == "timeout":
            raise httpx2.TimeoutException("read timeout")
        if spec == "unavailable":
            raise httpx2.ConnectError("connection refused")
        text = json.dumps(spec)
        # The seam's decoded answer carries the model's JSON both at the top
        # level and as the completion's message content.
        return {**spec, "choices": [{"message": {"content": text}}]}

    monkeypatch.setattr(grounding, "_post_json", fake_post)
    return state

def _install_fleet(monkeypatch, vms, hashes, *, rect=None, head=_HEAD):
    """Replace the host seams: a head-native capture with ITS OWN identity, a recorded click, a DECOY resolve id."""
    from PIL import Image

    from hyperv_mcp import console as cm
    from hyperv_mcp import vmident as vm

    rect = list(rect or [0, 0, 1920, 1080])
    state = {"clicks": [], "waits": [], "inputs": [], "hashes": {k: list(v) for k, v in hashes.items()}}

    def _hash(key, peek=False):
        seq = state["hashes"].get(key) or ["0" * 64]
        return seq[0] if peek or len(seq) == 1 else seq.pop(0)

    def fake_resolve(cfg, vm_name="", vm_id=""):
        return vm.VMRef(id="00000000-0000-0000-0000-000000000000", name="DECOY-VM")

    def fake_info(cfg, vm_name="", vm_id=""):
        return {"ok": True, "vm_id": "", "vm_name": vm_name, "head_horizontal": head[0],
                "head_vertical": head[1], "head_resolution": [head[0], head[1]],
                "boot_epoch": 1700000000}

    def fake_shot(cfg, vm_name="", width=0, height=0, save_path="", vm_id="", **kw):
        key = vm_id or vm_name
        w, h = width or head[0], height or head[1]
        meta = {"ok": True, "vm_id": vms[key], "vm_name": key, "width": w, "height": h,
                "frame_hash": _hash(key), "boot_epoch": 999, "used_fallback": False,
                "head_resolution": [head[0], head[1]], "content_rect": list(rect),
                "captured_at": "2026-11-30T00:00:00Z"}
        return cm.Frame.from_image(Image.new("RGB", (w, h)), "image/png"), meta

    def fake_click(cfg, vm_name="", x=None, y=None, frame_width=0, frame_height=0,
                   button=1, vm_id="", frame_hash="", commit_guard=False,
                   verified_frame_hash="", **kw):
        state["clicks"].append({"vm": vm_id or vm_name, "x": x, "y": y,
                                 "frame_width": frame_width, "frame_height": frame_height,
                                 "frame_hash": frame_hash, "commit_guard": commit_guard,
                                 "verified_frame_hash": verified_frame_hash})
        hx, hy = cm._scale_to_head(x or 0, y or 0, frame_width, frame_height, head, content_rect=list(rect))
        return {"ok": True, "head_x": hx, "head_y": hy, "x": x, "y": y,
                "frame_hash": frame_hash, "button": button}

    def fake_wait(cfg, vm_name="", stable_ms=0, timeout_s=0, width=0, height=0,
                  baseline_hash="", **kw):
        state["waits"].append({"vm": vm_name, "baseline_hash": baseline_hash,
                               "width": width, "height": height})
        return {"ok": True, "stable": True, "stop_reason": "stable",
                "changed": True, "frame_hash": _hash(vm_name, peek=True)}

    def _rec(name):
        def rec(cfg, vm_name="", *a, **k):
            state["inputs"].append(name)
            return {"ok": True}
        return rec

    monkeypatch.setattr(vm, "resolve", fake_resolve)
    monkeypatch.setattr(cm, "get_display_info", fake_info)
    monkeypatch.setattr(cm, "screenshot", fake_shot)
    monkeypatch.setattr(cm, "click", fake_click)
    if hasattr(cm, "wait_frame_stable"):
        monkeypatch.setattr(cm, "wait_frame_stable", fake_wait)
    for verb in ("type_text", "press_key", "key_combo", "mouse_move", "scroll"):
        if hasattr(cm, verb):
            monkeypatch.setattr(cm, verb, _rec(verb))
    return state

def _flatten(value):
    """Every scalar AND every nested sequence reachable from a structure."""
    if isinstance(value, dict):
        return [x for item in value.values() for x in _flatten(item)]
    if isinstance(value, (list, tuple, set)):
        out = [value]
        for item in value:
            if isinstance(item, (dict, list, tuple, set)):
                out.extend(_flatten(item))
        return out
    return [value]

def _has_pair(answer, pair) -> bool:
    """True when the answer carries the given (x, y) pair somewhere."""
    pairs = []
    for item in _flatten(answer):
        if isinstance(item, dict) and "x" in item and "y" in item:
            item = (item["x"], item["y"])
        if isinstance(item, (list, tuple)) and len(item) == 2:
            try:
                pairs.append((int(item[0]), int(item[1])))
            except (TypeError, ValueError):
                pass
    return pair in pairs

def _audit_rows(path: str) -> list:
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]

def _sent_image_sizes(payload) -> list:
    """The pixel size of every image the request carried."""
    from PIL import Image

    out = []
    for item in _flatten(payload):
        if isinstance(item, str) and item.startswith("data:image"):
            out.append(Image.open(io.BytesIO(base64.b64decode(item.split(",", 1)[1]))).size)
    return out

def _schemas(mod) -> dict:
    return {t.name: (getattr(t, "input_schema", None) or t.inputSchema) for t in asyncio.run(mod.get_mcp().list_tools())}

@pytest.fixture()
def fresh_server():
    def make(environ: dict):
        import hyperv_mcp.server as server_module
        mod = importlib.reload(server_module)
        mod.bootstrap(environ)
        return mod
    yield make
    importlib.reload(sys.modules["hyperv_mcp.server"])


# --- AC2 -- the grounding tools are gated on the grounder block -----------

def test_grounding_tools_are_absent_from_the_schema_without_a_grounder_block(fresh_server):
    """AC2: with no grounder block the grounding tools are NOT published."""
    schemas = _schemas(fresh_server({}))
    assert not {"hyperv_console_locate", "hyperv_console_click_target"} & set(schemas), "no grounding tool may be published"
    assert len(schemas) == 101, "the default schema is UNCHANGED"

def test_grounding_tools_are_published_with_their_lease_detach_and_confirm_parameters(tmp_path, fresh_server):
    """AC2: a configured grounder block publishes both grounding tools."""
    doc = {"grounder": {"base_url": "http://127.0.0.1:9/v1", "model": _MODEL_NAME,
                        "api_key_env": _KEY_ENV, "coord_format": "qwen25vl", "timeout_s": 5, "samples": 3}}
    p = tmp_path / "cfg.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    mod = fresh_server({"HYPERV_MCP_CONFIG": str(p)})
    schemas = _schemas(mod)
    for name in ("hyperv_console_locate", "hyperv_console_click_target"):
        assert name in schemas, f"a configured grounder block must publish {name}"
    locate = schemas["hyperv_console_locate"].get("properties", {})
    click = schemas["hyperv_console_click_target"].get("properties", {})
    assert "target" in locate and "region" in locate, f"locate takes target+region: {sorted(locate)}"
    assert "confirm" not in locate, "the locate tool never acts, so it has no confirm"
    assert "confirm" in click, "the click tool must carry an explicit confirm"
    assert "detach" in click and "idempotency_key" in click, f"click is detachable: {sorted(click)}"
    assert "lease_id" in click and "fencing_token" in click, f"click takes the lease params: {sorted(click)}"
    scopes = {n: s for t in ("TOOL_SCOPES", "OPTIONAL_TOOL_SCOPES")
              for n, s in (getattr(mod, t, {}) or {}).items()}
    assert scopes.get("hyperv_console_click_target") == "console", "the click tool carries the console scope"


# --- AC3/AC4 -- the adapters, the consensus and the six statuses ---------

_SC = _answer(point=[240, 135])
_NOT_FOUND = {"found": False}

# (id, coord_format, samples, answers, status, agreement, frame point, forbidden)
_CASES = [
    ("qwen25vl-absolute-pixels", "qwen25vl", 3, [_SC], "located", 1.0, _FRAME_POINT, None),
    ("qwen25vl-resized-image", "qwen25vl", 3, [_answer(point=[240, 135], image_size=[960, 540])], "located", 1.0, (480, 270), None),
    ("qwen3vl-normalized", "qwen3vl", 3, [_answer(point=[500, 500])], "located", 1.0, _FRAME_POINT, None),
    ("qwen3vl-ignores-image-size", "qwen3vl", 3, [_answer(point=[500, 500], image_size=[1920, 1080])], "located", 1.0, _FRAME_POINT, None),
    ("agreement-7-of-8", "qwen25vl", 8, [_SC] * 7 + [_answer(point=[60, 60])], "located", 0.875, _FRAME_POINT, None),
    ("two-of-eight-is-no-consensus", "qwen25vl", 8, [_SC] * 2 + [_answer(point=[p, 10]) for p in (10, 100, 190, 280, 370, 460)], "low_confidence", None, None, (_FRAME_POINT,)),
    ("a-3-of-8-minority-is-no-consensus", "qwen25vl", 8, [_SC] * 3 + [_answer(point=[120, 60])] * 2 + [_answer(point=[60, 20])] + [_NOT_FOUND] * 2, "low_confidence", None, None, (_FRAME_POINT, (480, 240), (240, 80))),
    ("equal-clusters-are-a-tie", "qwen25vl", 4, [_SC] * 2 + [_answer(point=[120, 60])] * 2, "low_confidence", None, None, (_FRAME_POINT, (480, 240))),
    ("one-sample-never-locates", "qwen25vl", 1, [_SC], "low_confidence", None, None, (_FRAME_POINT,)),
    ("inside-the-tolerance", "qwen25vl", 4, [_answer(point=[500, 500], image_size=[1920, 1080])] * 2 + [_answer(point=[511, 500], image_size=[1920, 1080])] * 2, "located", 1.0, (500, 500), None),
    ("outside-the-tolerance", "qwen25vl", 4, [_answer(point=[500, 500], image_size=[1920, 1080])] * 2 + [_answer(point=[513, 500], image_size=[1920, 1080])] * 2, "low_confidence", None, None, ((500, 500), (513, 500))),
    ("a-not-found-sample-adds-no-point", "qwen25vl", 3, [_SC] * 2 + [_NOT_FOUND], "located", 2 / 3, _FRAME_POINT, None),
    ("all-not-found", "qwen25vl", 3, [_NOT_FOUND] * 3, "not_found", None, None, (_FRAME_POINT,)),
    ("a-timeout-outranks-the-agreement", "qwen25vl", 3, [_SC, "timeout", _SC], "timeout", None, None, (_FRAME_POINT,)),
    ("a-timeout-outranks-an-unavailable", "qwen25vl", 2, ["timeout", "unavailable"], "timeout", None, None, (_FRAME_POINT,)),
    ("an-unavailable-sample-fails-the-locate", "qwen25vl", 3, [_SC, "unavailable", _SC], "unavailable", None, None, (_FRAME_POINT,)),
    ("a-malformed-answer-is-unavailable", "qwen25vl", 3, [_answer(point=["a", "b"])], "unavailable", None, None, (_FRAME_POINT,)),
    ("a-missing-image-size-is-unavailable", "qwen25vl", 3, [{"found": True, "point": [240, 135]}], "unavailable", None, None, (_FRAME_POINT,)),
    ("a-point-outside-the-model-box", "qwen25vl", 3, [_answer(point=[9999, 10])], "unavailable", None, None, (_FRAME_POINT,)),
]

@pytest.mark.parametrize("case", _CASES, ids=[c[0] for c in _CASES])
def test_grounding_adapter_and_consensus_fixtures(monkeypatch, tmp_path, case):
    """AC3/AC4: the adapter, the consensus rule and the six statuses, fixture by fixture."""
    tag = "AC3 test_grounding_adapter_and_consensus_fixtures"
    _id, coord_format, samples, answers, status, agreement, frame_point, forbidden = case
    grounding = _grounding(tag)
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"), samples=samples, coord_format=coord_format)
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    backend = _install_backend(monkeypatch, grounding, answers)

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == status, f"{tag}: {_id} must answer {status!r}, got {answer.get('status')!r}"
    assert answer["ok"] is (status == "located"), f"{tag}: ok is true only for a located answer"
    sent = json.dumps([backend["payloads"][0], backend["headers"][0]], default=str)
    assert _TARGET in sent, f"{tag}: the request must name the grounding target"
    assert _SECRET in sent, f"{tag}: the configured api_key_env must be sent"
    if status == "located":
        assert _has_pair(answer, frame_point), f"{tag}: {_id} must report the agreed point {frame_point}"
        assert abs(float(answer["agreement"]) - agreement) < 1e-6, f"{tag}: {_id} agreement {agreement}"
    else:
        assert not any(_has_pair(answer, p) for p in (forbidden or ())), f"{tag}: {_id} must not report a point"
    assert fleet["clicks"] == [] and fleet["inputs"] == [], f"{tag}: {_id} must not attempt any input"

def test_visual_grounding_reports_unavailable_backend_without_readiness_claim(monkeypatch, tmp_path):
    """AC4: an unreachable backend answers 'unavailable', claims nothing, acts on nothing."""
    tag = "AC4 test_visual_grounding_reports_unavailable_backend_without_readiness_claim"
    grounding = _grounding(tag)
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, ["unavailable"])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "unavailable", f"{tag}: a transport failure answers 'unavailable'"
    assert answer["ok"] is False, f"{tag}: an unreachable backend is not ok"
    assert not _has_pair(answer, _FRAME_POINT), f"{tag}: a failed grounding never produces a point"
    frame = answer["frame"]
    assert frame["vm_id"] == _GUIDS["vm-a"], f"{tag}: the frame keeps the capture's canonical GUID"
    assert frame["vm_name"] == "vm-a", f"{tag}: the frame keeps the capture's name"
    assert frame["frame_hash"] == "a" * 64, f"{tag}: the frame keeps its hash"
    assert (frame["width"], frame["height"]) == _HEAD, f"{tag}: the frame keeps the captured dimensions"
    assert 1700000000 in _flatten(frame), f"{tag}: the boot epoch from the display read is disclosed"
    assert not any("ready" in str(k).lower() for k in answer), f"{tag}: no readiness claim"
    assert fleet["clicks"] == [] and fleet["inputs"] == [], f"{tag}: no input may be attempted"

def test_visual_grounding_reports_the_disabled_status_without_a_grounder_block(monkeypatch, tmp_path):
    """AC4: the module-level 'disabled' arm answers its own status."""
    tag = "AC4 test_visual_grounding_reports_the_disabled_status_without_a_grounder_block"
    grounding = _grounding(tag)
    from hyperv_mcp.config import Config

    cfg = Config.from_dict({"allowed_vm_patterns": ["*"]})
    assert cfg.grounder is None, f"{tag}: the fixture must have no grounder block"
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_SC])

    answer = grounding.locate(cfg, "vm-a", _TARGET)

    assert answer["status"] == "disabled", f"{tag}: an absent grounder block answers 'disabled'"
    assert answer["ok"] is False, f"{tag}: a disabled backend is not ok"
    assert not _has_pair(answer, _FRAME_POINT), f"{tag}: a disabled backend has no point"
    assert isinstance(answer.get("frame"), dict), f"{tag}: the answer always carries a frame block"
    assert fleet["clicks"] == [] and fleet["inputs"] == [], f"{tag}: no input may be attempted"


# --- AC5 -- every observation stays bound to its own capture --------------

def test_visual_grounding_preserves_vm_frame_identity_across_fleet_calls(monkeypatch, tmp_path):
    """AC5: concurrent observations for three VMs never cross-attach."""
    tag = "AC5 test_visual_grounding_preserves_vm_frame_identity_across_fleet_calls"
    grounding = _grounding(tag)
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    vms = {"shared-vm": "11111111-1111-1111-1111-111111111111",
           "agent-a-vm": "22222222-2222-2222-2222-222222222222",
           "agent-b-vm": "33333333-3333-3333-3333-333333333333"}
    hashes = {"shared-vm": ["a" * 64], "agent-a-vm": ["b" * 64], "agent-b-vm": ["c" * 64]}
    _install_fleet(monkeypatch, vms, hashes=hashes)
    # out-of-order completions: the answers must not follow the completion order
    _install_backend(monkeypatch, grounding, [_SC], delays=[0.05, 0.0, 0.02])

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futures = {name: pool.submit(grounding.locate, cfg, name, _TARGET) for name in vms}
        answers = {name: fut.result(timeout=60) for name, fut in futures.items()}

    assert set(answers) == set(vms), f"{tag}: every VM must answer"
    seen = set()
    for name, guid in vms.items():
        frame = answers[name]["frame"]
        assert frame["vm_id"] == guid, f"{tag}: {name} must keep its OWN capture's GUID"
        assert frame["vm_name"] == name, f"{tag}: {name} must keep its own name"
        assert frame["frame_hash"] == hashes[name][0], f"{tag}: {name} must keep its own frame hash"
        seen.add(frame["frame_hash"])
    assert len(seen) == len(vms), f"{tag}: the three frames are distinct and must not be shared"


# --- AC6 -- the audit row carries the bounded target and the result -------

def test_grounding_audit_row_records_the_target_and_the_result(monkeypatch, tmp_path):
    """AC6: every terminal outcome writes an audit row with target and result."""
    tag = "AC6 test_grounding_audit_row_records_the_target_and_the_result"
    grounding = _grounding(tag)
    from hyperv_mcp import auditlog

    monkeypatch.setenv(_KEY_ENV, _SECRET)
    audit = tmp_path / "audit.jsonl"
    cfg = _cfg(audit=str(audit))
    auditlog.init(cfg)
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    _install_backend(monkeypatch, grounding, [_SC])
    long_target = _TARGET + "." * 5000

    located = grounding.locate(cfg, "vm-a", _TARGET)
    assert located["status"] == "located", f"{tag}: the locate must succeed"

    rows = _audit_rows(str(audit))
    assert rows, f"{tag}: a grounding call must write an audit row"
    good = [r for r in rows if isinstance(r.get("result"), dict) and "located" in _flatten(r["result"])]
    assert good, f"{tag}: the audit row must carry the structured result, rows={rows!r}"
    detail = good[0].get("detail")
    assert isinstance(detail, str) and detail, f"{tag}: the audit row must carry the target in `detail`"
    assert _TARGET in detail, f"{tag}: the detail must name the target {_TARGET!r}"
    assert _has_pair(good[0]["result"], _FRAME_POINT), f"{tag}: the result must carry the located point"
    assert "a" * 64 in json.dumps(good[0]["result"]), f"{tag}: the result must carry the frame identity"

    _install_backend(monkeypatch, grounding, [_NOT_FOUND])
    negative = grounding.locate(cfg, "vm-a", long_target)
    assert negative["status"] == "not_found", f"{tag}: the second arm must be not_found"
    rows = _audit_rows(str(audit))
    bad = [r for r in rows if isinstance(r.get("result"), dict) and "not_found" in _flatten(r["result"])]
    assert bad, f"{tag}: the not-found outcome must be audited, rows={rows!r}"
    bounded = bad[0].get("detail")
    assert isinstance(bounded, str) and bounded, f"{tag}: the detail must be a string"
    assert bounded.startswith(_TARGET), f"{tag}: the bounded detail must still identify the target"
    assert len(bounded) < len(long_target), f"{tag}: the recorded target must be BOUNDED"
    assert _SECRET not in json.dumps(rows, default=str), f"{tag}: the api key must never be audited"
    assert _MARK not in json.dumps(rows, default=str), f"{tag}: the backend body must never be audited"


# --- AC7 -- the click rides the existing console input path ---------------

def test_grounding_click_target_clicks_the_frame_point_with_the_observed_hash(monkeypatch, tmp_path):
    """AC7: the click carries the frame-space point, the observed hash and the guard."""
    tag = "AC7 test_grounding_click_target_clicks_the_frame_point_with_the_observed_hash"
    grounding = _grounding(tag)
    from hyperv_mcp import console as cm

    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    before_hash, after_hash = "a" * 64, "b" * 64
    fleet = _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": [before_hash, after_hash]},
                           rect=_LETTERBOX)
    _install_backend(monkeypatch, grounding, [_SC])

    answer = grounding.click_target(cfg, "vm-a", _TARGET, confirm=True)

    assert len(fleet["clicks"]) == 1, f"{tag}: exactly one click is dispatched, got {fleet['clicks']!r}"
    click = fleet["clicks"][0]
    assert (click["x"], click["y"]) == _FRAME_POINT, f"{tag}: the click carries the FRAME-space point"
    assert (click["frame_width"], click["frame_height"]) == _HEAD, f"{tag}: the ORIGINAL dimensions"
    assert click["frame_hash"] == before_hash, f"{tag}: the click must cite the observed frame hash"
    assert click["commit_guard"] is True, f"{tag}: the click must be commit-guarded"
    assert click["verified_frame_hash"] == before_hash, f"{tag}: the click must verify the observed hash"
    assert fleet["waits"], f"{tag}: the click must wait for a stable frame"
    wait = fleet["waits"][0]
    assert wait["baseline_hash"] == before_hash, f"{tag}: the wait uses the same-domain before hash"
    assert (wait["width"], wait["height"]) == _HEAD, f"{tag}: the wait uses the same pixel domain"
    head = cm._scale_to_head(_FRAME_POINT[0], _FRAME_POINT[1], _HEAD[0], _HEAD[1], _HEAD, content_rect=_LETTERBOX)
    assert _has_pair(answer, head), f"{tag}: the answer carries the click's reported head point {head}"
    blob = json.dumps(answer, default=str)
    assert before_hash in blob and after_hash in blob, f"{tag}: both hashes are reported"
    assert "stable" in blob, f"{tag}: the stop reason must be reported"
    assert fleet["inputs"] == [], f"{tag}: the click must ride console.click, not another verb"

    # a not-found answer must never click
    fleet["clicks"].clear()
    _install_backend(monkeypatch, grounding, [_NOT_FOUND])
    refused = grounding.click_target(cfg, "vm-a", _TARGET, confirm=True)
    assert refused["status"] == "not_found", f"{tag}: the click target must report the status"
    assert fleet["clicks"] == [] and fleet["inputs"] == [], f"{tag}: a not-found answer never clicks"


# --- AC9 -- the bounded region is the only thing that leaves the host -----

def test_grounding_region_is_the_only_thing_sent_to_the_backend(monkeypatch, tmp_path):
    """AC9: the crop leaves the host and the point maps back through the offset."""
    tag = "AC9 test_grounding_region_is_the_only_thing_sent_to_the_backend"
    grounding = _grounding(tag)
    monkeypatch.setenv(_KEY_ENV, _SECRET)
    cfg = _cfg(audit=str(tmp_path / "audit.jsonl"))
    _install_fleet(monkeypatch, _GUIDS, hashes={"vm-a": ["a" * 64]})
    # the model saw the 600x400 crop resized to 300x200
    backend = _install_backend(monkeypatch, grounding,
                               [_answer(point=[150, 100], image_size=[300, 200])])

    answer = grounding.locate(cfg, "vm-a", _TARGET, region=[100, 200, 700, 600])

    sizes = _sent_image_sizes(backend["payloads"][0])
    assert sizes, f"{tag}: the request must carry the captured image"
    assert sizes[0] == (600, 400), f"{tag}: only the requested region may leave the host, sent {sizes[0]}"
    assert _has_pair(answer, (400, 400)), f"{tag}: the point maps back through the crop offset"
    assert [100, 200, 700, 600] in [list(i) for i in _flatten(answer) if isinstance(i, (list, tuple))], f"{tag}: the region is reported"
