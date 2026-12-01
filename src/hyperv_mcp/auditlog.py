"""Structured, secret-safe audit logging for hyperv-mcp.

One JSON object per operation: timestamp, tool, vm_name, category, ok,
duration_ms, exit_code, error_class, timing, plus the correlation keys added
by issue #10 — agent_id (the authenticated caller's client_id, null on
stdio/anonymous), request_id (server-generated per audited call), and
job_id/relay_id when the operation addressed a guest job or relay. The
timing object (issue #20) is the per-call cost breakdown: lock_wait_ms,
ps_ms, ps_spawns and total_ms on every record, plus the guest-marker trio
ps_startup_ms / psdirect_session_ms / guest_ms when a script emitted one
(null otherwise — a missing measurement is absent, never zero). Command
content, file content and credentials are NEVER logged; all string fields
pass the redaction filter.

Sink: audit_log_path from config (JSONL, appended). When unset, a compact
one-line summary goes to stderr. When the server runs in unrestricted mode,
the stderr line is forced on so the bypass stays visible.
"""

from __future__ import annotations

import json
import math
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Literal

from mcp.server.auth.middleware.auth_context import get_access_token

from . import admission, credentials, logemit, vmlocks
from . import timing as timing_mod
from .config import Config

_lock = threading.Lock()
_config: Config | None = None

# Sentinel for "no value supplied — resolve it at write time". Distinguishes
# an explicit None (serialize null) from an unset value: agent_id resolves
# from the auth context, the admission fields from the admission ContextVar
# (issue #68 supplement: absent/None when no admit is in flight).
_UNSET_AGENT = object()


def current_agent_id() -> str | None:
    """The authenticated caller's client_id, or None outside a request.

    Public since issue #11: the job/relay tool layer passes this down as
    the ownership principal for registry entries (None = the unattributed
    local principal on stdio/anonymous/direct-module paths).
    """
    token = get_access_token()
    if token is not None and token.client_id:
        return str(token.client_id)
    return None


def init(cfg: Config) -> None:
    global _config
    _config = cfg


def _emit(line: str) -> None:
    path = _config.audit_log_path if _config else None
    if path:
        with _lock:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        if _config is not None and _config.unrestricted:
            # Unrestricted bypass stays visible even when a file sink is set.
            # Issue #57: the audit stream reaches the controller's redirected
            # per-user log, so it carries the same ISO-8601 UTC prefix.
            logemit.log_line(f"[hyperv-mcp audit] {line}")
    else:
        logemit.log_line(f"[hyperv-mcp audit] {line}")


@contextmanager
def tool_context(tool: str):
    """The CURRENT TOOL name, without an audit row.

    The vm_lock scope resolver reads the current tool name to decide the
    scope a call row carries, so a tool that declares a scope must be
    NAMED while it runs. Some tools write their own audit row (the
    grounding module does), and opening an operation for them would
    duplicate that row - so this sets the name for the duration of the
    block, resets it afterwards, and logs nothing.
    """
    token = vmlocks._current_tool.set(tool)
    try:
        yield
    finally:
        vmlocks._current_tool.reset(token)


def log_operation(
    *,
    tool: str,
    vm_name: str = "",
    category: str,
    ok: bool,
    duration_ms: int = 0,
    exit_code: int | None = None,
    error_class: str = "",
    agent_id: object = _UNSET_AGENT,
    request_id: str | None = None,
    job_id: str | None = None,
    relay_id: str | None = None,
    lease_ref: str | None = None,
    timing: dict | None = None,
    admission_class: object = _UNSET_AGENT,
    admission_wait_ms: object = _UNSET_AGENT,
    retry_after_ms: object = _UNSET_AGENT,
    detail: str | None = None,
    result: dict | None = None,
) -> None:
    if _config is None:
        return
    r = credentials.redact

    def _redact_value(value):
        """Every STRING inside a structured result, redacted.

        The result is a free-form structure - a status, a point, a frame
        identity, and (for a partial action) the text of an exception - so
        a secret can reach it nested inside a dict or a list. The
        redaction is applied RECURSIVELY, or the filter would only cover
        the top-level strings.
        """
        if isinstance(value, str):
            return r(value)
        if isinstance(value, dict):
            return {k: _redact_value(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [_redact_value(v) for v in value]
        return value
    if agent_id is _UNSET_AGENT:
        # Direct/out-of-band callers (e.g. the pre-tool rejection writer) get
        # the same identity resolution as context-managed operations.
        agent_value: str | None = current_agent_id()
    else:
        agent_value = agent_id  # type: ignore[assignment]
    # Issue #68 supplement (workstream C), the lease_ref field precedent:
    # admission telemetry rides every row — the class and measured park wait
    # of the call's admit (from the admission ContextVar when the writer did
    # not pass them explicitly; absent/None when no admit is in flight) and,
    # on busy refusals, the exception's retry hint. All additive: existing
    # consumers keep reading the earlier columns.
    if (
        admission_class is _UNSET_AGENT
        or admission_wait_ms is _UNSET_AGENT
    ):
        current = admission.current_admission()
        if admission_class is _UNSET_AGENT:
            admission_class = current[0] if current is not None else None
        if admission_wait_ms is _UNSET_AGENT:
            admission_wait_ms = current[1] if current is not None else None
    if retry_after_ms is _UNSET_AGENT:
        retry_after_ms = None
    elif isinstance(retry_after_ms, float):
        # Review round 1: the busy contract stays integer-typed at the audit
        # boundary too (a measured float hint rounds UP, never shorter).
        retry_after_ms = math.ceil(retry_after_ms)
    if request_id is None:
        # Generated per call, inside the body — never once per process.
        request_id = uuid.uuid4().hex
    record = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "tool": r(tool),
        "vm_name": r(vm_name),
        "category": r(category),
        "ok": ok,
        "duration_ms": duration_ms,
        "exit_code": exit_code,
        "error_class": r(error_class),
        "agent_id": agent_value if agent_value is None else r(str(agent_value)),
        "request_id": r(str(request_id)),
        "job_id": job_id if job_id is None else r(str(job_id)),
        "relay_id": relay_id if relay_id is None else r(str(relay_id)),
        # Issue #23 (review PRR-012): a 16-hex-char lease-id PREFIX -- never
        # the full handle -- so an operator can correlate lease audit rows
        # without the log becoming a capability disclosure.
        "lease_ref": (lease_ref if lease_ref is None else r(str(lease_ref))[:16]),
        # Issue #68 supplement (workstream C): the admit's class (LIGHT or
        # GENERAL, a fixed vocabulary) and measured park wait in ms; the
        # exception's retry hint on busy refusals. None when unset — a
        # missing measurement is absent, never zero.
        "admission_class": (
            admission_class if admission_class is None else r(str(admission_class))
        ),
        "admission_wait_ms": admission_wait_ms,
        "retry_after_ms": retry_after_ms,
        # Per-call cost breakdown (issue #20): additive, so existing log
        # consumers keep reading duration_ms. A caller with no collector of its
        # own (the pre-body rejection writer) reports the honest zeroes.
        "timing": timing if timing is not None else timing_mod.zeroed(),
        # Issue #46: the grounding payload. `detail` names WHAT was asked for
        # (the bounded grounding target) and `result` carries the structured
        # outcome (the status, the located point, the frame identity). Both
        # are additive and optional: every other audited path leaves them
        # None, and the API key and the backend response body never reach
        # them.
        "detail": None if detail is None else r(str(detail)),
        "result": _redact_value(result),
    }
    _emit(json.dumps(record, ensure_ascii=False))


# The error_class taxonomy lives in errors.classify (isinstance-based) and is
# shared with the tool envelopes, so an audit record's error_class always
# equals the envelope's (issue #9). The former exact-name _TAXONOMY table
# audited subclasses under their verbatim names (e.g. ConsoleError), which
# disagreed with the envelope's "transport".


class operation:  # noqa: N801 - context manager reads like a decorator
    """Context manager that audits a tool operation end to end.

    Guest/transfer tools attach the result outcome before returning:
        op = auditlog.operation(...)
        with op as op:
            result = fn(...)
            op.exit_code = result.get("exit_code")
            op.ok = bool(result.get("ok", True))
            op.error_class = result.get("error_class") or ""

    Correlation (issue #10): pass job_id=/relay_id= at CONSTRUCTION when the
    call addresses a known handle (follow-up tools) — __enter__ never
    overwrites them; start tools instead adopt the ids from the tool result
    after entry. agent_id (authenticated caller, null on stdio/anonymous) and
    request_id (server-generated per call) are resolved inside __enter__ so
    they are per-call, never per-process.
    """

    def __init__(
        self,
        *,
        tool: str,
        vm_name: str = "",
        category: str,
        job_id: str | None = None,
        relay_id: str | None = None,
        lease_ref: str | None = None,
    ) -> None:
        self.tool = tool
        self.vm_name = vm_name
        self.category = category
        self.start = 0.0
        self.exit_code: int | None = None
        self.ok = True
        self.error_class = ""
        self.job_id = job_id
        self.relay_id = relay_id
        self.lease_ref = lease_ref
        # Issue #46: the optional grounding payload. A caller sets these
        # inside the `with` block; the row carries them verbatim.
        self.detail: str | None = None
        self.result: dict | None = None
        self.agent_id: str | None = None
        self.request_id: str = ""
        self._tool_token: object | None = None
        self._timing_token: object | None = None

    def __enter__(self) -> operation:
        # The collector is installed first and its token kept per-instance, so
        # nested operations reset correctly. Python does NOT call __exit__
        # when __enter__ itself raises, so the statements below that can
        # raise (the agent-id resolution reads the live auth context) are
        # wrapped: the except arm resets BOTH contextvars itself, or the
        # collector would leak into the next operation on this thread
        # (feedback PRR-013).
        self._timing_token = timing_mod.start()
        try:
            self.start = time.monotonic()
            self.agent_id = current_agent_id()
            self.request_id = uuid.uuid4().hex
            # Issue #14: carry the tool name so a VMBusy raised anywhere inside
            # this operation can name the holder without signature plumbing.
            # The token is per-instance so nested operations reset correctly.
            self._tool_token = vmlocks._current_tool.set(self.tool)
        except BaseException:
            tool_token = getattr(self, "_tool_token", None)
            if tool_token is not None:
                vmlocks._current_tool.reset(tool_token)
                self._tool_token = None
            timing_token = getattr(self, "_timing_token", None)
            self._timing_token = None
            if timing_token is not None:
                timing_mod.finish(timing_token)  # resets the ContextVar
            raise
        return self

    def __exit__(self, exc_type, exc, tb) -> Literal[False]:
        # Reset before anything that can raise (issue #14 plan): a classify
        # or log failure must never leak the tool ContextVar into the next
        # task on this thread. The timing token is reset on the same
        # discipline — and before log_operation, so a broken sink cannot leak
        # a collector either.
        token = getattr(self, "_tool_token", None)
        if token is not None:
            vmlocks._current_tool.reset(token)
            self._tool_token = None
        timing_token = getattr(self, "_timing_token", None)
        if timing_token is not None:
            timing = timing_mod.finish(timing_token)  # type: ignore[arg-type]
            self._timing_token = None
        else:
            timing = timing_mod.zeroed()
        duration_ms = int((time.monotonic() - self.start) * 1000)
        if exc is not None:
            from . import errors  # late import: errors imports policy/media modules

            self.error_class = errors.classify(exc)
        log_operation(
            tool=self.tool,
            vm_name=self.vm_name,
            category=self.category,
            ok=self.ok and exc is None,
            duration_ms=duration_ms,
            exit_code=self.exit_code,
            error_class=self.error_class,
            agent_id=self.agent_id,
            request_id=self.request_id,
            job_id=self.job_id,
            relay_id=self.relay_id,
            lease_ref=self.lease_ref,
            timing=timing,
            detail=self.detail,
            result=self.result,
        )
        return False  # never swallow
