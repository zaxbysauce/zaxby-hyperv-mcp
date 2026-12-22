"""One error taxonomy shared by tool envelopes and the audit log.

Issue #9: every tool failure returns one envelope
{ok: false, error, error_class, retryable, retry_after_ms} delivered as a
CallToolResult with isError=true, classified by the SAME isinstance-based
function the audit log uses, so the audit record and the envelope can never
disagree.

Most-specific first. MediaError maps to "invalid" explicitly (PRR-020: its
faults are caller/vm-state faults — missing ISO, Gen1 VM, verify mismatch —
not transport); that is a documented divergence from the issue's taxonomy
sketch, pinned by tests/unit/test_errors_taxonomy.py.
"""

from __future__ import annotations

import json
import math
from typing import Any

from mcp.types import CallToolResult, TextContent

from . import policy
from .credentials import CredentialError
from .media import MediaError
from .vmlocks import VMBusy


class StreamUnavailable(ValueError):
    """Issue #135: the VM's helper advertises no `stream` forwarder.

    Subclasses `ValueError` so the module-level API keeps raising the same
    family its callers (and the frozen acceptance checks) already catch, while
    `classify` can report its OWN class instead of collapsing it into
    "invalid" — a caller must be able to branch on `stream_unavailable` and
    hear the remedy (`hyperv_ui_helper_provision`) without string-matching.
    """


__all__ = [
    "BUSY_RETRY_MS",
    "StreamUnavailable",
    "classify",
    "enrich_failure",
    "envelope",
    "failure_result",
    "retry_fields",
    "success_result",
]

# Fixed guidance until FND-14 (Workstream A PR 5 scope) derives
# retry_after_ms from the holder. Since [Workstream C] PR 1 (issue #14) the
# busy envelope additionally carries `holder` {tool, mode, since, held_ms},
# so a future derivation has the data it needs. `timeout` is deliberately
# NOT retryable for guest execution: the host killed its process tree but
# the guest-side child may still be running (README "Timeout semantics").
BUSY_RETRY_MS = 2000


def classify(exc: BaseException) -> str:
    """Map an exception to the documented error_class taxonomy.

    isinstance-based, most-specific first. Unknown exception types default
    to "transport" (generic failure) so the catch-all envelope and the
    audit record always agree.
    """
    if isinstance(exc, policy.PolicyDenied):
        return "policy"
    if isinstance(exc, StreamUnavailable):
        # Issue #135: a helper without the `stream` forwarder is its own
        # class, so the tool envelope names it instead of "invalid".
        return "stream_unavailable"
    if isinstance(exc, CredentialError):
        return "credential"
    if isinstance(exc, VMBusy):
        return "busy"
    from .admission import AdmissionBusy  # late import: keeps the import graph unchanged

    if isinstance(exc, AdmissionBusy):
        # Issue #68 supplement (workstream C): admission-layer saturation is
        # busy/retryable, same class as a busy VM / saturated PS pool. The
        # exception's own retry_after_ms survives into the envelope (see
        # envelope(), the lease_conflict precedent) — VMBusy semantics are
        # unchanged (it has no retry_after_ms attribute, so it keeps the
        # fixed BUSY_RETRY_MS below).
        return "busy"
    # Issue #23: the lease taxonomy. EVERY LeaseError subclasses RuntimeError,
    # so these arms must sit BEFORE the ValueError/TimeoutError/catch-all tail
    # or every lease refusal would report "transport". Ordering, not just
    # membership, decides the outcome (round-4 critic finding R4).
    from .leases import (
        LeaseConflict,
        LeaseExpired,
        LeaseFenced,
        LeaseNotOwned,
        LeaseRequired,
        LeaseUnknown,
    )

    if isinstance(exc, LeaseConflict):
        return "lease_conflict"
    if isinstance(exc, LeaseRequired):
        return "lease_required"
    if isinstance(exc, LeaseUnknown):
        return "lease_unknown"
    if isinstance(exc, LeaseExpired):
        return "lease_expired"
    if isinstance(exc, LeaseFenced):
        return "fenced"
    if isinstance(exc, LeaseNotOwned):
        return "lease_not_owned"
    from . import pswindows  # late import: errors -> media -> guestexec -> pswindows

    if isinstance(exc, pswindows.PowerShellBusy):
        # Issue #15: pool saturation is busy/retryable, same as a busy VM.
        return "busy"
    from .harvest import HarvestError, HarvestPrivilegeError  # late import: errors -> harvest -> guestexec

    if isinstance(exc, HarvestPrivilegeError):
        # Issue #33 AC13: the non-elevated refusal is a privilege fault,
        # reported (and audited) as its own class, never "transport".
        return "privilege"
    if isinstance(exc, HarvestError):
        # PRR-020: caller/vm-state faults (not Off, remote-host mode), not
        # transport — same doctrine as MediaError below.
        return "invalid"
    if isinstance(exc, MediaError):
        # PRR-020: caller/vm-state faults, not transport — matches the
        # shipped envelope contract (test_media_error_envelope_maps_invalid).
        return "invalid"
    if isinstance(exc, ValueError):
        return "invalid"
    if isinstance(exc, TimeoutError):
        return "timeout"
    from hyperv_mcp import allocator as _alloc  # noqa: PLC0415
    if isinstance(exc, _alloc.AllocatorError):
        # Issue #160: a dedicated-allocation fault is a caller/state fault,
        # not transport — matches the shipped envelope contract.
        return "invalid"
    return "transport"


def retry_fields(error_class: str) -> tuple[bool, int | None]:
    """Retry guidance for an error class: (retryable, retry_after_ms).

    lease_conflict is retryable, but its retry_after_ms is ms-to-expiry and
    only the exception carries it; envelope() fills it from the attribute
    (the same shape VMBusy uses for waited_ms)."""
    if error_class == "busy":
        return True, BUSY_RETRY_MS
    if error_class == "lease_conflict":
        return True, None
    if error_class == "privilege":
        return False, None
    return False, None


def _redact(text: str) -> str:
    from . import pswindows  # late import: avoids import-order coupling

    return pswindows.redact(text)


def _holder_field(exc: BaseException) -> dict[str, Any] | None:
    """Holder metadata from a VMBusy (issue #14), redacted like the error
    string: tool names pass through the filter, numeric fields pass as-is."""
    holder = getattr(exc, "holder", None)
    if not isinstance(holder, dict):
        return None
    return {
        k: (_redact(str(v)) if isinstance(v, str) else v)
        for k, v in holder.items()
    }


def envelope(exc: BaseException) -> dict[str, Any]:
    """Build the failure envelope for a raised exception."""
    error_class = classify(exc)
    retryable, retry_after_ms = retry_fields(error_class)
    out: dict[str, Any] = {
        "ok": False,
        "error": _redact(str(exc)),
        "error_class": error_class,
        "retryable": retryable,
        "retry_after_ms": retry_after_ms,
    }
    if retry_after_ms is None and error_class == "lease_conflict":
        attr = getattr(exc, "retry_after_ms", None)
        if isinstance(attr, int) and attr >= 0:
            out["retry_after_ms"] = attr
    if error_class == "busy":
        # Issue #68 supplement (workstream C): an AdmissionBusy carries its
        # own measured retry hint; a valid positive value OVERRIDES the
        # fixed BUSY_RETRY_MS (the lease_conflict preservation precedent).
        # VMBusy / PowerShellBusy have no retry_after_ms attribute, so their
        # semantics are unchanged. The hint may be measured as a float; the
        # busy contract stays integer-typed, so the boundary rounds UP
        # (never advise a shorter wait than was measured — review round 1).
        attr = getattr(exc, "retry_after_ms", None)
        if (
            isinstance(attr, (int, float))
            and not isinstance(attr, bool)
            and attr > 0
        ):
            out["retry_after_ms"] = attr if isinstance(attr, int) else math.ceil(attr)
    holder = _holder_field(exc)
    if holder is not None:
        out["holder"] = holder
    return out


def enrich_failure(env: dict[str, Any]) -> dict[str, Any]:
    """Add retry guidance to a module-built ok:false result dict.

    Module-level envelopes keep their own error_class (never reclassified);
    a dict missing one defaults to "transport". The five envelope keys are
    the minimum set — module diagnostics (timed_out, stopped, ...) ride
    along unchanged.
    """
    out = dict(env)
    error_class = str(out.get("error_class") or "transport")
    out["error_class"] = error_class
    if "retryable" in out:
        # M1 (PR #112 review): a module envelope that EXPLICITLY sets
        # retryable knows its own retry semantics (e.g. vm_remove's bounded
        # merge wait is retryable by design, though raised timeouts are
        # deliberately not) — explicit beats derived.
        out["retry_after_ms"] = out.get("retry_after_ms")
    else:
        retryable, retry_after_ms = retry_fields(error_class)
        out["retryable"] = retryable
        out["retry_after_ms"] = retry_after_ms
    # Parity with envelope(): a module-built busy dict that carries holder
    # metadata keeps it (defensive; modules currently don't set it).
    if isinstance(out.get("holder"), dict):
        out["holder"] = {
            k: (_redact(str(v)) if isinstance(v, str) else v)
            for k, v in out["holder"].items()
        }
    return out


def failure_result(env: dict[str, Any]) -> CallToolResult:
    """Deliver a failure envelope with isError=true.

    The SDK passes a returned CallToolResult through verbatim
    (FuncMetadata.convert_result), so this is the only mechanism by which
    a failure is visible at the protocol level.
    """
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(env))],
        structured_content=env,
        is_error=True,
    )


def success_result(blocks: list[Any]) -> CallToolResult:
    """Wrap a success payload's content blocks (isError=false).

    Blocks already carrying content types (ImageContent/TextContent) pass
    through; plain dicts (metadata sidecars, VM rows) each become one
    TextContent serialized with the same pydantic_core.to_json form
    FuncMetadata.convert_result uses, so the wire content is
    byte-identical to the converted-list delivery on every interpreter.
    """
    from pydantic_core import to_json

    content: list[Any] = []
    for block in blocks:
        if isinstance(block, dict):
            content.append(
                TextContent(
                    type="text",
                    text=to_json(block, fallback=str, indent=2).decode(),
                )
            )
        else:
            content.append(block)
    return CallToolResult(content=content, structured_content=None, is_error=False)
