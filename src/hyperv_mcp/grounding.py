"""The optional visual grounding backend (issue #46).

UI Automation can only reach screens that expose elements. The grounding
backend covers the rest - firmware, WinPE/MDT wizards, OOBE, the logon
screen, UAC's secure desktop - by asking an EXTERNAL model where a named
target sits in a captured console frame.

The backend is OFF by default: without a ``grounder`` block in the config
``cfg.grounder`` is ``None`` and the grounding tools are not registered at
all. When it IS configured the model is still never hosted in-process -
``base_url`` names an OpenAI-compatible endpoint the operator runs.

Three properties this module holds, each one a contract rather than a
convention:

* **A visual result is a bounded suggestion tied to one frame.** Every
  answer carries the frame identity it was derived from, and a frame that
  could not be captured is a failure, never a guess.
* **A failure is never a point.** The statuses are distinct: ``not_found``
  (the model answered and reported the target absent) is a NEGATIVE visual
  result, and ``unavailable`` / ``timeout`` / ``low_confidence`` /
  ``disabled`` are failures. Only ``located`` carries a point.
* **A locate never acts.** Only :func:`click_target` dispatches input, and
  only after an explicit confirmation and an agreed point.
"""

from __future__ import annotations

import base64
import io
import json
import math
import os
import time
from typing import Any

from . import auditlog
from . import console as console_module
from .config import Config, GrounderConfig

#: The status vocabulary. Six closed values; anything else is a bug.
STATUS_LOCATED = "located"
STATUS_NOT_FOUND = "not_found"
STATUS_DISABLED = "disabled"
STATUS_UNAVAILABLE = "unavailable"
STATUS_TIMEOUT = "timeout"
STATUS_LOW_CONFIDENCE = "low_confidence"

STATUSES = (
    STATUS_LOCATED,
    STATUS_NOT_FOUND,
    STATUS_DISABLED,
    STATUS_UNAVAILABLE,
    STATUS_TIMEOUT,
    STATUS_LOW_CONFIDENCE,
)

#: The coordinate adapters. "qwen25vl" reports absolute pixels in the
#: model's own resized image; "qwen3vl" reports coordinates normalized to
#: 0..1000.
COORD_FORMATS = ("qwen25vl", "qwen3vl")

#: The normalized coordinate space the qwen3vl family uses.
NORMALIZED_SPAN = 1000

#: Frame-space clustering tolerance, in pixels. A fixed constant (not an
#: operator knob) so two implementations of the consensus agree on which
#: answers describe the same point.
TOLERANCE_PX = 12

#: Hard cap on the backend's response body.
MAX_RESPONSE_BYTES = 64 * 1024

#: How much of the grounding target is recorded in the audit row.
TARGET_DETAIL_LIMIT = 256

#: The settle window after a click, in milliseconds, and its deadline.
SETTLE_STABLE_MS = 1500
SETTLE_TIMEOUT_S = 30


class GrounderError(RuntimeError):
    """A grounding failure that carries its own status."""

    def __init__(self, status: str, message: str,
                 frame: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.frame = frame or {}


def _post_json(url: str, payload: dict, headers: dict, timeout_s: float) -> dict:
    """The ONE outbound seam. Every backend call goes through it."""
    import httpx2

    with httpx2.Client(timeout=timeout_s) as client:
        response = client.post(url, json=payload, headers=headers)
    if response.status_code >= 400:
        raise httpx2.HTTPStatusError(
            f"the grounding backend refused the request "
            f"({response.status_code})",
            request=response.request, response=response)
    body = response.content
    if len(body) > MAX_RESPONSE_BYTES:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the grounding backend's answer exceeds the response cap")
    return response.json()


# ---------------------------------------------------------------------------
# coordinate adapters
# ---------------------------------------------------------------------------

def _finite_pair(raw: Any) -> tuple[float, float] | None:
    """The (x, y) a raw answer carries, or None when it carries none."""
    if isinstance(raw, dict):
        if "x" in raw and "y" in raw:
            raw = (raw["x"], raw["y"])
        elif "point" in raw:
            raw = raw["point"]
        elif "point_2d" in raw:
            raw = raw["point_2d"]
        elif "bbox" in raw:
            box = raw["bbox"]
            if isinstance(box, (list, tuple)) and len(box) == 4:
                try:
                    raw = ((float(box[0]) + float(box[2])) / 2.0,
                           (float(box[1]) + float(box[3])) / 2.0)
                except (TypeError, ValueError):
                    return None
    if not isinstance(raw, (list, tuple)) or len(raw) != 2:
        return None
    try:
        x = float(raw[0])
        y = float(raw[1])
    except (TypeError, ValueError):
        return None
    if not (math.isfinite(x) and math.isfinite(y)):
        return None
    return x, y


def map_point(raw: Any, *, coord_format: str, model_size: tuple[int, int],
              frame_size: tuple[int, int]) -> tuple[int, int] | None:
    """Map a backend's raw point into the captured frame's coordinate space.

    ``qwen25vl``: the point is absolute pixels in the image the MODEL saw, so
    the divisor is that image's size - never a guess about the host.
    ``qwen3vl``: the point is normalized to 0..1000 and the image size is
    irrelevant.

    A point outside the model's own space is REFUSED, in BOTH formats: it
    cannot describe anything in the frame, and clamping it would turn an
    unusable answer into a plausible-looking edge point that a confirmed
    click could then act on.
    """
    pair = _finite_pair(raw)
    if pair is None:
        return None
    if coord_format not in COORD_FORMATS:
        return None
    model_w, model_h = int(model_size[0]), int(model_size[1])
    frame_w, frame_h = int(frame_size[0]), int(frame_size[1])
    if frame_w <= 0 or frame_h <= 0:
        return None
    if coord_format == "qwen25vl":
        if model_w <= 0 or model_h <= 0:
            return None
        if not (0 <= pair[0] <= model_w and 0 <= pair[1] <= model_h):
            return None
        x = pair[0] * frame_w / model_w
        y = pair[1] * frame_h / model_h
    else:
        # A normalized coordinate outside 0..1000 is not a point in the image
        # at all - it is refused, never clamped to an edge.
        if not (0 <= pair[0] <= NORMALIZED_SPAN and 0 <= pair[1] <= NORMALIZED_SPAN):
            return None
        x = pair[0] * frame_w / NORMALIZED_SPAN
        y = pair[1] * frame_h / NORMALIZED_SPAN
    return (max(0, min(int(round(x)), frame_w - 1)),
            max(0, min(int(round(y)), frame_h - 1)))


# ---------------------------------------------------------------------------
# the consensus
# ---------------------------------------------------------------------------

def _lower_median(values: list[int]) -> int:
    ordered = sorted(values)
    return ordered[(len(ordered) - 1) // 2]


def consensus(points: list[tuple[int, int]], samples: int,
              tolerance: int = TOLERANCE_PX) -> tuple[tuple[int, int] | None, float]:
    """The agreed point and the agreement score (cluster size / samples).

    The points are clustered greedily in a deterministic order: each point
    joins the first cluster whose representative is within ``tolerance``
    pixels of it, otherwise it starts a new one. The representative is the
    cluster's lower-median element. Two clusters of the same size are a
    REFUSAL, not an arbitrary tie-break.
    """
    usable = sorted((int(x), int(y)) for x, y in points)
    if not usable:
        return None, 0.0
    clusters: list[list[tuple[int, int]]] = []
    for point in usable:
        placed = False
        for cluster in clusters:
            rep = cluster[(len(cluster) - 1) // 2]
            if math.dist(point, rep) <= tolerance:
                cluster.append(point)
                placed = True
                break
        if not placed:
            clusters.append([point])
    best = max(len(cluster) for cluster in clusters)
    winners = [cluster for cluster in clusters if len(cluster) == best]
    if len(winners) > 1:
        return None, 0.0
    cluster = winners[0]
    rep = cluster[(len(cluster) - 1) // 2]
    total = int(samples) if samples else len(usable)
    return rep, (len(cluster) / total if total else 0.0)


# ---------------------------------------------------------------------------
# the backend exchange
# ---------------------------------------------------------------------------

def _model_answer(raw: Any) -> dict:
    """The model's own object, wherever the backend put it."""
    if not isinstance(raw, dict):
        return {}
    choices = raw.get("choices")
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        message = choices[0].get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if isinstance(content, str) and content.strip():
            try:
                decoded = json.loads(content)
            except (TypeError, ValueError):
                decoded = None
            if isinstance(decoded, dict):
                return decoded
    for key in ("data", "result"):
        nested = raw.get(key)
        if isinstance(nested, dict):
            return nested
    return raw


def _raw_point(answer: dict) -> Any:
    for key in ("point", "point_2d"):
        if key in answer:
            return answer[key]
    if "x" in answer and "y" in answer:
        return (answer["x"], answer["y"])
    if "bbox" in answer:
        return answer["bbox"]
    return None


def _model_size(answer: dict) -> tuple[int, int] | None:
    for key in ("model_size", "image_size"):
        value = answer.get(key)
        if isinstance(value, (list, tuple)) and len(value) == 2:
            try:
                return int(value[0]), int(value[1])
            except (TypeError, ValueError):
                return None
    return None


def _request_instruction(coord_format: str) -> str:
    """The instruction that matches the CONFIGURED adapter.

    The instruction and the adapter must agree: a model asked for pixels
    whose answer is read as normalized coordinates (or the other way round)
    would be silently mislocated, and a confirmed click would then act on the
    wrong point. The grammar is therefore selected by the SAME
    ``coord_format`` the adapter reads.
    """
    if coord_format == "qwen25vl":
        return (
            "Point at the target in this image. Answer with JSON: "
            '{"found": true, "point": [x, y], "model_size": [w, h]} where x and '
            "y are PIXELS in the image you were given and model_size is the "
            'size of that image, or {"found": false} if it is not there.'
        )
    return (
        "Point at the target in this image. Answer with JSON: "
        '{"found": true, "point": [x, y]} where x and y are NORMALIZED to '
        "0..1000 (0 is the left edge, 1000 the right edge), or "
        '{"found": false} if it is not there.'
    )


def _endpoint(grounder: GrounderConfig, target: str, image_b64: str
              ) -> tuple[str, dict, dict]:
    """The request URL, payload and headers for one sample."""
    url = grounder.base_url.rstrip("/") + "/chat/completions"
    instruction = _request_instruction(grounder.coord_format)
    payload = {
        "model": grounder.model,
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text",
                 "text": f"{instruction} The target is: {target}."},
                {"type": "image_url",
                 "image_url": {"url": f"data:image/png;base64,{image_b64}"}},
            ],
        }],
    }
    headers = {"Content-Type": "application/json"}
    if grounder.api_key_env:
        api_key = os.environ.get(grounder.api_key_env, "")
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
    return url, payload, headers


def _png_bytes(image: Any) -> bytes:
    """Encode an image as PNG for the request.

    The frame is already an in-memory image (the console layer's Frame is a
    PIL Image subclass), so it is saved directly - it is never re-opened
    from a path or a buffer.
    """
    buffer = io.BytesIO()
    image.convert("RGB").save(buffer, format="PNG")
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# the observation seam
# ---------------------------------------------------------------------------

def _empty_frame() -> dict[str, Any]:
    return {"vm_id": "", "vm_name": "", "frame_hash": "", "width": 0,
            "height": 0, "boot_epoch": None, "content_rect": None,
            "captured_at": None, "used_fallback": False}


def _head_of(value: Any) -> tuple[int, int] | None:
    """The head resolution a metadata block carries, in either shape."""
    if value is None:
        return None
    if isinstance(value, dict):
        try:
            return int(value["horizontal"]), int(value["vertical"])
        except (KeyError, TypeError, ValueError):
            return None
    if isinstance(value, (list, tuple)) and len(value) == 2:
        try:
            return int(value[0]), int(value[1])
        except (TypeError, ValueError):
            return None
    return None


def _observe(cfg: Config, vm_name: str, vm_id: str):
    """Capture the frame and return it with its OWN identity.

    The identity comes from the CAPTURE's metadata, never from a separate
    resolve: a second read could name a different VM than the one that was
    actually photographed.

    The head the mapping uses is the CAPTURE's own head, and a capture that
    did not come back at the head's native resolution is REFUSED: a
    downsample is not a head-native observation, and grounding a small
    target in a downsampled frame misses it.
    """
    info = console_module.get_display_info(cfg, vm_name, vm_id)
    display_head = None
    try:
        display_head = (int(info["head_horizontal"]), int(info["head_vertical"]))
    except (KeyError, TypeError, ValueError):
        display_head = None
    width = display_head[0] if display_head else 1024
    height = display_head[1] if display_head else 768
    frame, meta = console_module.screenshot(cfg, vm_name, width=width,
                                            height=height, vm_id=vm_id)
    if frame is None:
        raise GrounderError(STATUS_UNAVAILABLE,
                            "the console capture returned no frame")
    capture_head = _head_of(meta.get("head_resolution"))
    if capture_head and display_head and capture_head != display_head:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the display head changed between the display read and the "
            "capture; the frame cannot be mapped to head space")
    head = capture_head or display_head
    captured = (int(meta.get("width") or 0), int(meta.get("height") or 0))
    if head and captured and captured != head:
        raise GrounderError(
            STATUS_UNAVAILABLE,
            "the console capture did not come back at the head's native "
            "resolution; a downsample is not a head-native observation")
    boot_epoch = info.get("boot_epoch")
    identity = {
        "vm_id": str(meta.get("vm_id") or ""),
        "vm_name": str(meta.get("vm_name") or ""),
        "frame_hash": str(meta.get("frame_hash") or ""),
        "width": captured[0],
        "height": captured[1],
        "boot_epoch": boot_epoch,
        "content_rect": meta.get("content_rect"),
        "captured_at": meta.get("captured_at"),
        "used_fallback": bool(meta.get("used_fallback")),
        "head_resolution": ({"horizontal": head[0], "vertical": head[1]}
                            if head else None),
    }
    return frame, meta, identity, head


def _crop(frame: Any, meta: dict, region: list[int] | None):
    """The part of the frame that may leave the host, and its offset."""
    if not region:
        return frame, (0, 0)
    left, top, right, bottom = (int(v) for v in region)
    width = int(meta.get("width") or 0)
    height = int(meta.get("height") or 0)
    if not (0 <= left < right <= width and 0 <= top < bottom <= height):
        raise GrounderError(STATUS_UNAVAILABLE,
                            "the requested region is outside the frame")
    return frame.crop((left, top, right, bottom)), (left, top)


def _to_head(point: tuple[int, int], meta: dict,
             head: tuple[int, int] | None) -> tuple[int, int]:
    """Map a frame-space point into head space with the EXISTING mapping."""
    if not head:
        return point
    return console_module._scale_to_head(
        point[0], point[1], int(meta.get("width") or 0),
        int(meta.get("height") or 0), head,
        content_rect=meta.get("content_rect"))


# ---------------------------------------------------------------------------
# the audit row
# ---------------------------------------------------------------------------

def _audit(cfg: Config, tool: str, vm_name: str, target: str,
           answer: dict, ok: bool | None = None) -> None:
    """Record the grounding target and the structured result.

    The target is BOUNDED, the API key and the backend body never reach the
    row, and the row is written for EVERY terminal outcome. ``ok`` overrides
    the answer's own flag - the click path passes the ACTION's outcome, so a
    click whose dispatch or settle failed is never audited as a success.
    """
    detail = target[:TARGET_DETAIL_LIMIT]
    result = {
        "status": answer.get("status", ""),
        "frame": answer.get("frame") or {},
    }
    point = answer.get("frame_point")
    if point is not None:
        result["point"] = [int(point[0]), int(point[1])]
    agreement = answer.get("agreement")
    if agreement is not None:
        result["agreement"] = float(agreement)
    if "click_ok" in answer:
        result["click_ok"] = bool(answer["click_ok"])
        result["clicked"] = bool(answer.get("clicked"))
    if answer.get("click_error_class"):
        result["click_error_class"] = str(answer["click_error_class"])
    auditlog.log_operation(
        tool=tool, vm_name=vm_name, category="read",
        ok=bool(answer.get("ok")) if ok is None else bool(ok),
        duration_ms=0,
        error_class=str(answer.get("error_class") or ""),
        detail=detail, result=result)


# ---------------------------------------------------------------------------
# the public surface
# ---------------------------------------------------------------------------

def locate(cfg: Config, vm_name: str = "", target: str = "",
           *, region: list[int] | None = None, vm_id: str = "") -> dict:
    """Locate ``target`` on the VM's console and answer a point."""
    grounder = cfg.grounder
    if grounder is None:
        answer = {"status": STATUS_DISABLED, "ok": False,
                  "error_class": STATUS_DISABLED,
                  "error": "no grounder block is configured",
                  "frame": _empty_frame()}
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer)
        return answer
    try:
        frame, meta, identity, head = _observe(cfg, vm_name, vm_id)
    except GrounderError as exc:
        answer = {"status": exc.status, "ok": False,
                  "error_class": exc.status, "error": exc.message,
                  "frame": exc.frame or _empty_frame()}
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer)
        return answer
    try:
        crop, offset = _crop(frame, meta, region)
        # The model's point describes the CROP it was shown, so the adapter
        # maps into the crop's own space and the crop offset carries the
        # point back into the full frame.
        if region:
            crop_size = (int(region[2]) - int(region[0]),
                         int(region[3]) - int(region[1]))
        else:
            crop_size = (int(meta.get("width") or 0),
                         int(meta.get("height") or 0))
        image_b64 = base64.b64encode(_png_bytes(crop)).decode("ascii")
        url, payload, headers = _endpoint(grounder, target, image_b64)
        deadline = time.monotonic() + float(grounder.timeout_s)
        samples = max(1, int(grounder.samples))
        points: list[tuple[int, int]] = []
        not_found = False
        failure: str | None = None
        for _ in range(samples):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                failure = STATUS_TIMEOUT
                break
            try:
                raw = _post_json(url, payload, headers, remaining)
                decoded = _model_answer(raw)
                if decoded.get("found") is False:
                    not_found = True
                    continue
                model_size = _model_size(decoded)
                if model_size is None:
                    # The image size is only the qwen25vl adapter's divisor;
                    # the normalized adapter does not use it, so its absence is
                    # not a reason to reject an otherwise usable answer.
                    if grounder.coord_format == "qwen25vl":
                        failure = _worse(failure, STATUS_UNAVAILABLE)
                        continue
                    model_size = (0, 0)
                mapped = map_point(_raw_point(decoded),
                                   coord_format=grounder.coord_format,
                                   model_size=model_size,
                                   frame_size=crop_size)
                if mapped is None:
                    failure = _worse(failure, STATUS_UNAVAILABLE)
                    continue
            except GrounderError as exc:
                failure = _worse(failure, exc.status)
                continue
            except Exception as exc:
                failure = _worse(failure, _transport_status(exc))
                continue
            points.append((mapped[0] + offset[0], mapped[1] + offset[1]))
    except ValueError:
        raise
    except Exception as exc:
        failure = _transport_status(exc)
    if failure is not None:
        answer = {"status": failure, "ok": False, "error_class": failure,
                  "error": "the grounding backend did not answer usably",
                  "frame": identity}
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer)
        return answer
    if not points:
        status = STATUS_NOT_FOUND if not_found else STATUS_LOW_CONFIDENCE
        answer = {"status": status, "ok": False, "error_class": status,
                  "error": "the grounding backend reported no point for this "
                           "target",
                  "frame": identity}
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer)
        return answer
    point, score = consensus(points, samples)
    # A strict MAJORITY of the CONFIGURED samples must agree (the score is
    # cluster_size / samples, so the majority is score > 0.5), and one sample
    # is never a consensus.
    if point is None or samples < 2 or score <= 0.5:
        answer = {"status": STATUS_LOW_CONFIDENCE, "ok": False,
                  "error_class": STATUS_LOW_CONFIDENCE,
                  "error": "the grounding backend's samples did not agree on "
                           "a point",
                  "agreement": score, "frame": identity}
        _audit(cfg, "hyperv_console_locate", vm_name, target, answer)
        return answer
    answer = {
        "status": STATUS_LOCATED,
        "ok": True,
        "error_class": "",
        "frame_point": [int(point[0]), int(point[1])],
        "point": [int(v) for v in _to_head(point, meta, head)],
        "agreement": score,
        "frame": identity,
        "backend": {"model": grounder.model,
                    "coord_format": grounder.coord_format},
    }
    if region:
        answer["region"] = [int(v) for v in region]
    _audit(cfg, "hyperv_console_locate", vm_name, target, answer)
    return answer


def _transport_status(exc: BaseException) -> str:
    """The status a transport failure maps to.

    ``httpx2``'s timeout exception does NOT subclass the builtin
    ``TimeoutError``, so the mapping is explicit.
    """
    import httpx2

    if isinstance(exc, httpx2.TimeoutException):
        return STATUS_TIMEOUT
    return STATUS_UNAVAILABLE


def _worse(current: str | None, candidate: str) -> str:
    """The status to report when two samples failed differently.

    A TIMEOUT outranks an unreachable backend: the backend was asked and
    did not answer in time, which is a different fault from "it is not
    there", and the caller must be able to tell them apart.
    """
    if current is None:
        return candidate
    if current == STATUS_TIMEOUT:
        return current
    if candidate == STATUS_TIMEOUT:
        return candidate
    return current


def click_target(cfg: Config, vm_name: str = "", target: str = "",
                 *, region: list[int] | None = None, vm_id: str = "",
                 confirm: bool = False) -> dict:
    """Locate the target and click it, through the EXISTING console path.

    The click carries the FRAME-space point and the observed frame hash, so
    the console layer performs the only conversion inside its input lock and
    can refuse a frame that has moved on. A locate that did not agree on a
    point NEVER clicks.

    EVERY exit is audited as a CLICK attempt - the refusal, the locate
    failure and the completed click alike - so the action's identity and
    outcome are never lost behind the locate's own row.
    """
    if confirm is not True:
        answer = {"status": STATUS_DISABLED, "ok": False,
                  "error_class": "confirm",
                  "error": "the grounding click requires an explicit confirm",
                  "clicked": False, "click_ok": False, "click_error_class": "confirm",
                  "frame": _empty_frame()}
        _audit(cfg, "hyperv_console_click_target", vm_name, target, answer,
               ok=False)
        return answer
    try:
        located = locate(cfg, vm_name, target, region=region, vm_id=vm_id)
    except Exception as exc:
        # A locate that raised is still a CLICK attempt, and it is audited as
        # a failed one.
        answer = {"status": STATUS_UNAVAILABLE, "ok": False,
                  "error_class": "console",
                  "error": f"the click path failed: {exc}",
                  "clicked": False, "click_ok": False,
                  "click_error_class": "console", "frame": _empty_frame()}
        _audit(cfg, "hyperv_console_click_target", vm_name, target, answer,
               ok=False)
        raise
    if not located.get("ok"):
        # The locate refused. The CLICK attempt is still audited, so the row
        # says what was asked for and why nothing was dispatched.
        answer = dict(located, clicked=False, click_ok=False)
        _audit(cfg, "hyperv_console_click_target", vm_name, target, answer,
               ok=False)
        return answer
    identity = located["frame"]
    frame_point = located["frame_point"]
    width = int(identity.get("width") or 0)
    height = int(identity.get("height") or 0)
    before_hash = str(identity.get("frame_hash") or "")
    dispatched = False
    try:
        click = console_module.click(
            cfg, vm_name, x=int(frame_point[0]), y=int(frame_point[1]),
            frame_width=width, frame_height=height, vm_id=vm_id,
            frame_hash=before_hash, commit_guard=True,
            verified_frame_hash=before_hash)
        dispatched = True
        wait = console_module.wait_frame_stable(
            cfg, vm_name, stable_ms=SETTLE_STABLE_MS,
            timeout_s=SETTLE_TIMEOUT_S, width=width, height=height,
            baseline_hash=before_hash, vm_id=vm_id)
    except Exception as exc:
        answer = dict(located, ok=False, clicked=dispatched, click_ok=False,
                      click_error_class="console", error_class="console",
                      error=f"the click path failed: {exc}")
        _audit(cfg, "hyperv_console_click_target", vm_name, target, answer,
               ok=False)
        raise
    answer = dict(located)
    answer["clicked"] = True
    answer["click_ok"] = True
    answer["click"] = click
    answer["before_hash"] = before_hash
    answer["after_hash"] = str(wait.get("frame_hash") or "")
    answer["stop_reason"] = str(wait.get("stop_reason") or "")
    answer["stable"] = bool(wait.get("stable"))
    if click.get("head_x") is not None:
        answer["head_point"] = [int(click["head_x"]), int(click["head_y"])]
    # The settle's frame is the POST-CLICK frame the issue asks for. The
    # settle only carries an image on a STABLE outcome, so an unchanged or
    # deadline settle is completed with a fresh capture; if that capture
    # fails too, the answer says so explicitly rather than looking complete.
    final = wait.get("image")
    if final is not None:
        answer["final_frame"] = final
        answer["final_frame_hash"] = answer["after_hash"]
        answer["final_frame_source"] = "settle"
    else:
        try:
            final, final_meta, _fh, _fe = _observe(cfg, vm_name, vm_id)
        except Exception as exc:
            answer["final_frame_error"] = (
                f"the post-click frame could not be captured: {exc}")
        else:
            # The fallback capture is a LATER observation than the settle, so
            # it reports its OWN hash and canonical identity - the settle's
            # hash stays in after_hash. A consumer can therefore always tie
            # the returned image to the observation that produced it.
            answer["final_frame"] = final
            answer["final_frame_hash"] = str(final_meta.get("frame_hash") or "")
            answer["final_frame_identity"] = {
                "vm_id": str(final_meta.get("vm_id") or ""),
                "vm_name": str(final_meta.get("vm_name") or ""),
                "width": int(final_meta.get("width") or 0),
                "height": int(final_meta.get("height") or 0),
            }
            answer["final_frame_source"] = "capture"
    _audit(cfg, "hyperv_console_click_target", vm_name, target, answer)
    return answer
