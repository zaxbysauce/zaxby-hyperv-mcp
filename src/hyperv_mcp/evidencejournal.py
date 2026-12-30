"""Evidence run journal (issue #131).

An opt-in append-only journal: while an evidence run is open, every MUTATING
tool call (the tools the lease gate recognises via ``server.TOOL_SCOPES`` —
the default mutating map — plus ``server.OPTIONAL_TOOL_SCOPES``, the map for
the tools that exist only when the operator configured them) appends one JSONL
line to a journal file under
the run directory, recording the call, its raw result, and the frames captured
immediately before and after it. Stopping the run writes a SHA-256 manifest
covering every file in the directory, so a reviewer can prove a cited receipt
was not edited after the fact; where ffmpeg is available and video was
requested at start, the frames are additionally assembled into an MP4 with a
per-step action marker.

Manifest scope edge (review ASK-152-1, swarm-critic adjudicated 2026-11-18):
the manifest records the bytes present when ``stop_run`` executed. If the
stop result carried a ``"tree kill FAILED"`` video note (ffmpeg termination
could not be established — never observed in practice), a LATER digest
mismatch on ``evidence.mp4`` is the expected result of that edge, not
evidence of tampering; the file was already flagged untrusted via
``video: None`` plus the note. Reusing a ``run_dir`` for a second run is
not supported.

Design commitments (from the frozen spec + plan-critic rounds):

* The record stores typed text as its LENGTH, never the text (AC2) — the
  journal must not become a secret store. Sensitive argument keys (text,
  value, script, command, expression, ...) are length-replaced, and the
  collected secret values are scrubbed from the serialized RESULT as well, so
  a command that echoes its own typed secret cannot leak it back in.
* ``username``/``password`` and any resolved ``secret_ref`` VALUE are never
  serialized (the hook reads arguments before ``_resolve_secret`` expands
  them).
* Opt-in: with no run open for a (agent, vm) the module does nothing and every
  tool behaves byte-identically to before (AC5). ``begin`` returns None in
  that case; the guard hooks are all no-ops on a None token.
* Frame capture (screenshots) lives under ``run_dir/frames/`` through the
  console capture seam (already host-write gated at start); a capture failure
  records null frame fields and NEVER fails the journaled call.

The module holds no reference to ``server`` at import time (server imports
this module), avoiding an import cycle: ``install()`` injects the mutating
predicate, the config getter, and the screenshot function at bootstrap.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import threading
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import evidenceverify, fsidentity

# Argument keys whose string values are typed text / executable content: these
# are recorded by LENGTH, never verbatim (AC2), and their values are collected
# for result-scrubbing (PC10). Matched case-insensitively on the leaf key.
_SENSITIVE_KEYS = frozenset({
    "text", "value", "script", "command", "expression", "scancodes", "value_b64",
    # issue #152 review F-007: per-keystroke input slots are content too —
    # a caller can spell arbitrary text one press_key at a time.
    "key", "keys", "modifiers",
})
# Keys that carry credentials: never serialized at all (value -> length only).
_NEVER_KEYS = frozenset({"password", "username", "secret_ref", "secret", "cred"})
# prefix marking a scrub token that must match only its quoted repr form
# (sensitive-list elements; review F-007) — never the bare substring.
_QUOTED_MARK = "\x00quoted:"
# key-name slots whose values are echoed only through {x!r} validation
# errors: scrubbed repr-form-only (F-007 round-4), not exact-replaced.
_ECHO_ONLY_KEYS = frozenset({"key", "keys", "modifiers"})

_HEX64 = re.compile(r"[0-9a-f]{64}")
_MAX_ARG_STR = 2000  # cap on non-sensitive string fields kept verbatim

# ---- injected seams (set by server.install) --------------------------------

def _no_config() -> Any:
    return None


def _not_mutating(name: str) -> bool:
    return False


_get_config: Callable[[], Any] = _no_config
_is_mutating: Callable[[str], bool] = _not_mutating
_screenshot: Callable[..., dict] | None = None


def install(*, get_config: Callable[[], Any],
            is_mutating: Callable[[str], bool],
            screenshot: Callable[..., dict]) -> None:
    """Wire the module to the server at bootstrap (breaks the import cycle).

    ``screenshot(cfg, *, vm_name, vm_id, save_path, width, height)`` returns a
    dict with ``frame_hash`` and the written ``saved_path`` (console.screenshot
    metadata), or ``{}`` on failure — never raises into the journaled call.
    """
    global _get_config, _is_mutating, _screenshot
    _get_config = get_config
    _is_mutating = is_mutating
    _screenshot = screenshot


# ---- run registry ----------------------------------------------------------

class _Run:
    def __init__(self, run_id: str, run_dir: Path, agent: str | None,
                 vms: list[str], video: bool,
                 root_identity: tuple[str, str]) -> None:
        self.run_id = run_id
        self.run_dir = run_dir
        self.root_identity = root_identity
        self.agent = agent
        # normalized canonical VM GUIDs this run covers; empty means all VMs.
        self.vms = {v.strip().casefold() for v in vms if v and v.strip()}
        self.video = video
        self.frames_dir = run_dir / "frames"
        self.journal_path = run_dir / "journal.jsonl"
        self.state = "open"          # open -> closing -> closed
        self.inflight = 0
        self.seq = 0
        self.lock = threading.Lock()
        self.frames: list[tuple[int, str, str, Path]] = []  # (seq, role, tool, path)
        self.started_at = time.monotonic()
        # Issue #159: durable identity of this run and its admission records.
        self.nonce = uuid.uuid4().hex
        self.append_failed = False
        self.finalizer_token = ""
        self.final_result: dict | None = None

    def covers(self, agent: str | None, vm_ids: set[str]) -> bool:
        if self.agent != agent:
            return False
        if not self.vms:
            return True
        return bool(self.vms & vm_ids)


_RUNS: dict[str, _Run] = {}
_RUNS_LOCK = threading.Lock()
# review F-011: an agent that never stops its runs would grow the registry
# (and on-disk run dirs) without bound; refuse a new start past the open cap.
_MAX_OPEN_RUNS = 16


def reset_for_tests() -> None:
    """Drop all runs (test isolation). Not for production use."""
    with _RUNS_LOCK:
        _RUNS.clear()


def shutdown() -> None:
    """Drop the run registry and the injected seams (process teardown).

    The one-shot CLI installs the seams to verify a bundle; this releases them
    without depending on the test-only hook (review F-012 /
    intent-architecture-06).
    """
    global _get_config, _is_mutating, _screenshot
    with _RUNS_LOCK:
        _RUNS.clear()
    _get_config = _no_config
    _is_mutating = _not_mutating
    _screenshot = None


def _vm_ids_from_arguments(arguments: dict, cfg: Any = None) -> set[str]:
    """Resolve every supplied VM identity before evidence coverage is tested."""
    ids: set[str] = set()
    references: list[tuple[str, str]] = []

    def collect(values: dict) -> None:
        name = values.get("vm_name")
        vm_id = values.get("vm_id")
        if ((name is not None and not isinstance(name, str))
                or (vm_id is not None and not isinstance(vm_id, str))):
            raise JournalReservationRefused("VM identity values must be strings")
        name = name.strip() if isinstance(name, str) else ""
        vm_id = vm_id.strip() if isinstance(vm_id, str) else ""
        if name or vm_id:
            references.append((name, vm_id))

    collect(arguments)
    plans = arguments.get("plans")
    if isinstance(plans, list):
        for plan in plans:
            if isinstance(plan, dict):
                collect(plan)
    from . import vmident

    config = cfg if cfg is not None else _get_config()
    for name, vm_id in references:
        if not name and not vm_id:
            continue
        try:
            resolved = vmident.resolve(config, vm_name=name, vm_id=vm_id)
        except Exception as exc:
            raise JournalReservationRefused(
                f"VM identity resolution refused: {exc}") from exc
        resolved_id = str(getattr(resolved, "id", "") or "").strip()
        if not resolved_id:
            raise JournalReservationRefused(
                "VM identity resolution returned no canonical VM id")
        ids.add(resolved_id.casefold())
    return ids


def has_open_run(agent: str | None, vm_ids: set[str]) -> bool:
    with _RUNS_LOCK:
        active = [r for r in _RUNS.values() if r.state == "open"]
    return any(r.covers(agent, vm_ids) for r in active)


def current_agent() -> str | None:
    # Late import to avoid a cycle at module load; auditlog has no dependency
    # on evidencejournal.
    from . import auditlog

    return auditlog.current_agent_id()


# ---- operation-scoped identity enforcement ---------------------------------


def _identity_guard(function):
    @functools.wraps(function)
    def wrapped(*args, **kwargs):
        token = args[0] if args else None
        if isinstance(token, JournalToken):
            run = token.run
        elif args and isinstance(args[0], _Run):
            run = args[0]
        else:
            return function(*args, **kwargs)
        try:
            finish_deadline = (time.monotonic() + 5.0
                               if function.__name__ == "finish" else None)
            while True:
                try:
                    with fsidentity.acquire_identity(
                            _get_config(), run.run_dir, run.root_identity):
                        return function(*args, **kwargs)
                except fsidentity.LockContention as exc:
                    # A reserved event must be resolved even when a live lease
                    # holder never releases the root.
                    if (isinstance(token, JournalToken)
                            and token.counted and token.event_id):
                        if function.__name__ == "finish":
                            if (finish_deadline is not None
                                    and time.monotonic() < finish_deadline):
                                time.sleep(min(0.01, max(
                                    0.0, finish_deadline - time.monotonic())))
                                continue
                            try:
                                with fsidentity.acquire_identity_unlocked(
                                        _get_config(), run.run_dir,
                                        run.root_identity):
                                    if not token.dispatched:
                                        kwargs["outcome"] = "refusal"
                                        refusal_result = {
                                            "ok": False,
                                            "error": "identity lease contention",
                                        }
                                        if args and args[0] is token:
                                            args = (token, refusal_result, *args[2:])
                                        else:
                                            kwargs["result"] = refusal_result
                                    return function(*args, **kwargs)
                            except fsidentity.IdentityError as lease_exc:
                                run.append_failed = True
                                try:
                                    evidenceverify.record_failure(
                                        _get_config(), run.run_id, token.event_id,
                                        f"identity lease contention: {lease_exc}")
                                except Exception:
                                    pass
                                with run.lock:
                                    if token.counted:
                                        run.inflight -= 1
                                        token.counted = False
                                token.finished = True
                                raise
                        if function.__name__ == "arm_pre":
                            token.finish(
                                {"ok": False,
                                 "error": "identity lease contention"},
                                outcome="refusal")
                            raise JournalReservationRefused(
                                "could not acquire evidence root lease") from exc
                    raise
                except fsidentity.IdentityError as exc:
                    # The root identity changed during a contention retry.
                    # Record a durable failure instead of writing through a
                    # stale path or leaving the reserved event unresolved.
                    if not (isinstance(token, JournalToken)
                            and token.counted and token.event_id):
                        raise
                    run.append_failed = True
                    try:
                        evidenceverify.record_failure(
                            _get_config(), run.run_id, token.event_id,
                            f"identity lease contention: {exc}")
                    except Exception:
                        pass
                    with run.lock:
                        if token.counted:
                            run.inflight -= 1
                            token.counted = False
                    token.finished = True
                    raise
        except Exception:
            if (isinstance(token, JournalToken)
                    and function.__name__ == "finish" and token.dispatched):
                run.append_failed = True
            if isinstance(token, JournalToken) and token.counted:
                with run.lock:
                    run.inflight -= 1
                    token.counted = False
                token.finished = True
            raise
    return wrapped


# ---- argument/result sanitization ------------------------------------------

def _sanitize_args(obj: Any, secrets: list[str]) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in _ECHO_ONLY_KEYS and isinstance(v, str):
                # key name slots (review F-007): content is echoed only via
                # {x!r} in validation errors, so the token is collected for
                # repr-form-only scrubbing; exact replacement of a short key
                # name (e.g. "a") would rewrite every occurrence in
                # unrelated result metadata.
                if v:
                    secrets.append(_QUOTED_MARK + v)
                out[k] = len(v)
            elif kl in _ECHO_ONLY_KEYS and isinstance(v, list):
                for item in v:
                    if isinstance(item, str) and item:
                        secrets.append(_QUOTED_MARK + item)
                out[k] = len(v)
            elif kl in _SENSITIVE_KEYS and isinstance(v, str):
                if v:
                    secrets.append(v)
                out[k] = len(v)
            elif kl in _SENSITIVE_KEYS and isinstance(v, list):
                # scancodes / keys lists: record count, not contents. The
                # elements are collected for QUOTED-FORM-ONLY scrubbing
                # (review F-007 round-2): a validation error echoes an
                # invalid element via repr ("unknown key 'x'"), so scrubbing
                # the quoted 'x' form closes that leak without the global
                # exact-replace corrupting unrelated result metadata (a
                # bare "a" in the scrub set would rewrite every 'a' in
                # hashes, ids and error text).
                for item in v:
                    if isinstance(item, str) and item:
                        secrets.append(_QUOTED_MARK + item)
                out[k] = len(v)
            elif kl in _NEVER_KEYS:
                # length-only AND collected for result scrubbing (review
                # F-007): an echoed credential value must not survive in the
                # serialized result.
                if isinstance(v, str) and v:
                    secrets.append(v)
                out[k] = len(v) if isinstance(v, str) else 0
            else:
                out[k] = _sanitize_args(v, secrets)
        return out
    if isinstance(obj, list):
        return [_sanitize_args(v, secrets) for v in obj]
    if isinstance(obj, str) and len(obj) > _MAX_ARG_STR:
        return obj[:_MAX_ARG_STR] + "..."
    return obj


def _scrub_text(text: str, secrets: list[str]) -> str:
    for s in secrets:
        if s.startswith(_QUOTED_MARK):
            # echo-only token (sensitive key/keys/modifiers values and
            # sensitive list elements, review F-007): scrub the repr form
            # the validation errors actually emit ({x!r}) — repr() covers
            # escaping (backslash/newline) and both quote styles — never
            # the bare substring (would corrupt unrelated metadata such as
            # hashes and identifiers).
            t = s[len(_QUOTED_MARK):]
            text = text.replace(repr(t), f"<{len(t)} chars>")
        elif s:
            text = text.replace(s, f"<{len(s)} chars>")
    return text


def _sanitize_result_keys(obj: Any, *, top: bool = True) -> Any:
    """Result-side echo-slot redaction (review F-007 round-5, scoped rounds
    7-8): ONLY the TOP-LEVEL echo-only key slots (key/keys/modifiers) of the
    normalized result collapse — the only place a tool legitimately echoes
    back an input slot (e.g. the heartbeat result's "key"). Two deliberate
    narrowings from review: (1) content-sensitive keys (text/value/script/
    ...) are NEVER key-guessed on the result side — result fields under
    those names carry legitimate COMPUTED data (hyperv_cdp_eval returns its
    evaluation result as "value"; round-6's collapse-to-0 falsified real
    journal data), and the ARGUMENT side already enforces the typed-text
    content contract; (2) the redaction is NOT recursive — a nested dict is
    computed data (a CDP evaluation can legitimately return {"key": "abc"}),
    so key-name redaction inside it would corrupt results (round-8)."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if top and kl in _ECHO_ONLY_KEYS:
                # str/list echoes collapse (input slots); any other type is
                # passed through unchanged — a fabricated 0 would falsify
                # computed result data (review F-007 round-6 finding).
                out[k] = (len(v) if isinstance(v, str) else
                          (len(v) if isinstance(v, list) else v))
            else:
                out[k] = _sanitize_result_keys(v, top=False)
        return out
    if isinstance(obj, list):
        return [_sanitize_result_keys(v, top=False) for v in obj]
    return obj


def _scrub_result(obj: Any, secrets: list[str]) -> Any:
    if isinstance(obj, dict):
        return {k: _scrub_result(v, secrets) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_result(v, secrets) for v in obj]
    if isinstance(obj, str):
        return _scrub_text(obj, secrets)
    return obj


def _normalize_result(result: Any) -> dict | None:
    """Best-effort: turn a CallToolResult (or a raw dict) into the logical
    envelope dict the journal records (C1 asserts result.ok)."""
    if isinstance(result, dict):
        return result
    content = getattr(result, "content", result)
    if not isinstance(content, list):
        return None
    for part in content:
        if getattr(part, "type", "") == "text":
            try:
                parsed = json.loads(part.text)
            except (json.JSONDecodeError, AttributeError, TypeError):
                continue
            if isinstance(parsed, dict):
                return parsed
    return None


# ---- capture seam ----------------------------------------------------------

def _capture_frame(run: _Run, token: JournalToken, role: str) -> None:
    if _screenshot is None:
        return
    with run.lock:
        seq = run.seq
        run.seq += 1
    fname = f"{seq:06d}-{token.call_id}-{role}.png"
    frame_path = Path("frames") / fname
    save_path = run.run_dir / frame_path
    lease = fsidentity._ACTIVE_LEASE.get()
    if lease is not None:
        try:
            save_path = lease.operation_path(save_path)
        except fsidentity.IdentityError:
            return
    try:
        lease = fsidentity._ACTIVE_LEASE.get()
        if lease is not None:
            lease.validate()
        meta = _screenshot(
            _get_config(), vm_name=token.vm_name, vm_id=token.vm_id,
            save_path=str(save_path), width=token.width, height=token.height,
        ) or {}
        if lease is not None:
            lease.validate()
        h = meta.get("frame_hash")
        saved_path = meta.get("saved_path") or (
            str(save_path) if save_path.is_file() else None)
        if saved_path:
            logical_root = (lease.operation_path(lease.root)
                            if lease is not None else run.run_dir)
            saved_path = Path(saved_path).relative_to(logical_root).as_posix()
        if h and _HEX64.fullmatch(str(h)):
            if role == "pre":
                token.pre_frame_hash = h
                token.pre_frame_path = saved_path
            else:
                token.post_frame_hash = h
                token.post_frame_path = saved_path
            if saved_path:
                with run.lock:
                    run.frames.append((seq, role, token.tool, Path(saved_path)))
    except Exception:  # noqa: BLE001 — a capture hiccup must never fail the call
        return


# ---- per-call journal token ------------------------------------------------

class JournalReservationRefused(RuntimeError):
    """The durable admission record could not be reserved for this call.

    Raised from ``arm`` - which every dispatch route calls before its body -
    so a call that cannot be recorded is refused before any effect.
    """


class JournalToken:
    """One mutating call's journal state; finalized exactly once."""

    def __init__(self, run: _Run, tool: str, arguments: dict,
                 agent: str | None) -> None:
        self.run = run
        self.tool = tool
        self.agent = agent
        self.call_id = uuid.uuid4().hex[:8]
        # Issue #159: the durable event identity reserved at bind time, or a
        # refusal when the admission record could not be written.
        self.event_id = ""
        self.event_seq = 0
        self.refusal = ""
        self.dispatched = False
        self.finished = False
        # Review R2-F2: the inflight slot is reserved at BIND time (atomically
        # with run selection), not at arm time — otherwise stop can drain and
        # manifest during the bind->arm window while this token still writes.
        self.counted = False
        # True once the detached runner (or the tasks route) owns the token's
        # resolution: the inline guard's finally must NOT resolve it, or a
        # detached call would journal twice (once the divert handle, once the
        # real result). exactly-once is guarded by `finished` regardless.
        self.handed_off = False
        self.result: dict | None = None
        self.secrets: list[str] = []
        self.arguments = _sanitize_args(arguments or {}, self.secrets)
        self.pre_frame_hash: str | None = None
        self.pre_frame_path: str | None = None
        self.post_frame_hash: str | None = None
        self.post_frame_path: str | None = None
        self.width = int((arguments or {}).get("width") or 1024)
        self.height = int((arguments or {}).get("height") or 768)
        vn = (arguments or {}).get("vm_name")
        vi = (arguments or {}).get("vm_id")
        self.vm_name = vn if isinstance(vn, str) else ""
        self.vm_id = vi if isinstance(vi, str) else ""
        # Issue #159 review F-005: the VM identities this call was admitted
        # under, recorded on the line and compared with the admission record.
        self.vm_ids: list[str] = []
        self.t_start = time.monotonic()

    @_identity_guard
    def arm_pre(self) -> None:
        """Called immediately before the body dispatches input: capture the
        pre-frame. The inflight slot was already reserved at bind() time
        (R2-F2); never increment here or the counter double-counts.

        Issue #159: a bound call is ALWAYS recorded as dispatched. A run that
        closed between bind and arm must not make an executed body look
        undispatched, and a token whose durable reservation failed refuses
        here - before the caller's body - instead of silently skipping.
        """
        if self.dispatched or self.finished:
            return
        if self.refusal:
            raise JournalReservationRefused(self.refusal)
        self.dispatched = True
        try:
            evidenceverify.mark_dispatch(
                _get_config(), self.run.run_id, self.event_id)
        except Exception:  # noqa: BLE001 - verifier records are best effort;
            pass           # a missing record makes the run incomplete later
        _capture_frame(self.run, self, "pre")
        lease = fsidentity._ACTIVE_LEASE.get()
        if lease is not None:
            lease.validate()

    @_identity_guard
    def finish(self, result: Any = None, *, outcome: str = "body") -> None:
        """Append the single journal line and close the token. ``outcome`` is
        informational (body / refusal / reattach / cancel / exception)."""
        if self.finished:
            return
        self.finished = True
        run = self.run
        if self.result is None:
            self.result = _normalize_result(result)
        try:
            if self.dispatched:
                _capture_frame(run, self, "post")
            lease = fsidentity._ACTIVE_LEASE.get()
            if lease is not None:
                lease.validate()
        except Exception:
            with run.lock:
                if self.counted:
                    run.inflight -= 1
                    self.counted = False
            raise
        # Decrement inflight ONLY after the journal append (below): the stop
        # drain waits for this counter, so decrementing early lets stop
        # manifest a run before its final journal line exists (review F2).
        ts_mono = time.monotonic() - run.started_at
        line = {
            "seq": self._seq_stamp(run),
            "ts_utc": datetime.now(timezone.utc).isoformat(),
            "ts_monotonic": ts_mono,
            "run_id": run.run_id,
            "event_id": self.event_id,
            "event_seq": self.event_seq,
            "tool": self.tool,
            "vm_name": self.vm_name,
            "vm_ids": list(self.vm_ids),
            "category": "journal",
            "dispatched": self.dispatched,
            "outcome": outcome,
            "arguments": self.arguments,
            "result": _scrub_result(
                _sanitize_result_keys(self.result), self.secrets)
            if self.result is not None else None,
            "pre_frame_hash": self.pre_frame_hash,
            "pre_frame_path": self.pre_frame_path,
            "post_frame_hash": self.post_frame_hash,
            "post_frame_path": self.post_frame_path,
        }
        appended = False
        error_text = ""
        payload = ""
        if lease is not None:
            lease.validate()
        try:
            with run.lock:
                try:
                    if lease is not None:
                        lease.validate()
                    journal_path = (lease.operation_path(run.journal_path)
                                    if lease is not None else run.journal_path)
                    with open(journal_path, "a", encoding="utf-8") as fh:
                        try:
                            payload = json.dumps(line, ensure_ascii=False,
                                                 default=str, allow_nan=False)
                        except ValueError:
                            payload = json.dumps(_json_safe(line),
                                                 ensure_ascii=False,
                                                 default=str, allow_nan=False)
                        fh.write(payload + "\n")
                        fh.flush()
                    appended = True
                    if lease is not None:
                        lease.validate()
                finally:
                    # The counter is released ONLY after the journal append
                    # and its outcome witness are done (below), under the same
                    # lock the stop drain reads - no manifest before the final
                    # line (review F2) and none before the witness (F-002).
                    pass
        except (OSError, fsidentity.IdentityError) as exc:
            error_text = str(exc)
        # Issue #159: a lost line is a RECORDED failure, not a silent one. It
        # is never retried here - replaying the application action to recover
        # a log line is exactly what the contract forbids.
        if not appended:
            run.append_failed = True
        # Write the outcome witness BEFORE releasing the inflight slot
        # (review F-002): the stop drain waits on the counter, so no close can
        # scan the admission set before this record is durable. A transient
        # write failure is recorded, not swallowed, and a bounded repair at
        # close reconstructs it from the existing journal line.
        if self.event_id and lease is not None:
            lease.validate()
        if self.event_id:
            cfg = _get_config()
            canonical: dict | None = None
            if appended:
                try:
                    parsed = json.loads(payload)
                    canonical = parsed if isinstance(parsed, dict) else None
                except ValueError:
                    canonical = None
            try:
                evidenceverify.mark_outcome(
                    cfg, run.run_id, self.event_id,
                    outcome=outcome, appended=appended, line=canonical)
            except Exception as exc:  # noqa: BLE001 - the close reports it
                try:
                    trusted_digest = (
                        evidenceverify.line_digest(canonical)
                        if canonical is not None else "")
                except (TypeError, ValueError, UnicodeEncodeError):
                    trusted_digest = ""
                try:
                    evidenceverify.record_failure(
                        cfg, run.run_id, self.event_id,
                        f"outcome record failed: {exc}",
                        line_digest=trusted_digest)
                except Exception:  # noqa: BLE001 - cross-check refuses to seal
                    run.append_failed = True
            if not appended:
                try:
                    evidenceverify.record_failure(
                        cfg, run.run_id, self.event_id, error_text)
                except Exception:  # noqa: BLE001
                    run.append_failed = True
        with run.lock:
            if self.counted:
                run.inflight -= 1
                self.counted = False

    def _seq_stamp(self, run: _Run) -> int:
        with run.lock:
            return run.seq


# ---- lifecycle: begin / finish from the server hooks -----------------------

def begin(tool: str, arguments: dict, *, agent: str | None = None) -> JournalToken | None:
    """Create a journal token for a mutating call when a run covers it.

    Returns None (=> every hook below is a no-op) when no run is open for the
    (agent, vm) or the tool is not mutating. The token is bound BEFORE the body
    so every terminal outcome — body, refusal, replay, reattach, cancellation —
    resolves exactly one line.
    """
    if not _is_mutating(tool):
        return None
    vm_ids = _vm_ids_from_arguments(arguments or {}, _get_config())
    ag = agent if agent is not None else current_agent()
    with _RUNS_LOCK:
        run = next((r for r in _RUNS.values()
                    if r.state == "open" and r.covers(ag, vm_ids)), None)
        if run is None:
            return None
        token = JournalToken(run, tool, arguments or {}, ag)
        # Reserve the inflight slot AT BIND time, under the same global lock
        # stop uses to close admission (R2-F2). Stop can no longer observe
        # inflight==0 while a bound token has yet to append its line.
        with run.lock:
            if run.state != "open":
                return None
            run.inflight += 1
            token.counted = True
    # Issue #159: reserve the durable event identity BEFORE this token can be
    # dispatched. On failure the token carries a refusal; arm() raises it
    # before every route's body.
    token.vm_ids = sorted(vm_ids)
    if run.root_identity is None or not all(run.root_identity):
        with run.lock:
            if token.counted:
                run.inflight -= 1
                token.counted = False
        raise JournalReservationRefused(
            "legacy or incomplete evidence root identity claim")
    try:
        with fsidentity.acquire_identity(
                _get_config(), run.run_dir, run.root_identity):
            record = evidenceverify.reserve_event(
                _get_config(), run.run_id, tool=tool, vm_ids=vm_ids)
    except fsidentity.IdentityError as exc:
        with run.lock:
            if token.counted:
                run.inflight -= 1
                token.counted = False
        raise JournalReservationRefused(str(exc)) from exc
    except Exception as exc:  # noqa: BLE001 - converted to an explicit refusal
        with run.lock:
            if token.counted:
                run.inflight -= 1
                token.counted = False
        if isinstance(exc, JournalReservationRefused):
            raise
        token.refusal = f"could not reserve a durable evidence event: {exc}"
        return token
    token.event_id = str(record.get("event_id") or "")
    token.event_seq = int(record.get("seq") or 0)
    if not token.event_id:
        token.refusal = "could not reserve a durable evidence event"
    return token


def has_any_open_run() -> bool:
    with _RUNS_LOCK:
        return any(r.state == "open" for r in _RUNS.values())


def finish(token: JournalToken | None, result: Any = None, *,
           outcome: str = "body") -> None:
    """Resolve a token exactly once (no-op for None or an already-resolved
    token). The runner OWNS a handed-off token and calls this with its real
    result; the guard uses finish_if_unowned so a detached call is never
    journalled twice (review F1)."""
    if token is None or token.finished:
        return
    token.finish(result, outcome=outcome)


def finish_if_unowned(token: JournalToken | None, result: Any = None, *,
                      outcome: str = "body") -> None:
    """Guard-side finalizer: a handed-off token belongs to the runner."""
    if token is None or token.finished or token.handed_off:
        return
    token.finish(result, outcome=outcome)


def arm(token: JournalToken | None) -> None:
    """Mark the call as dispatching input and capture the pre-frame. A
    handed-off token is legitimately armed by its runner (review F1)."""
    if token is None or token.finished:
        return
    token.arm_pre()


def hand_off(token: JournalToken | None) -> None:
    """Give the token to a detached runner (guard's finally must not resolve)."""
    if token is not None:
        token.handed_off = True


# ---- run start / stop ------------------------------------------------------

def _iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def start_run(run_dir: str, vms: list[str] | None, *, agent: str | None = None,
              video: bool = False) -> dict:
    cfg = _get_config()
    if not run_dir or not str(run_dir).strip():
        return {"ok": False, "error": "run_dir is required", "error_class": "invalid"}
    # host-write gate on the run root (policy.check_host_write is enforced by
    # the console capture seam too; validate up front so start fails closed).
    from . import guestexec, policy, vmident

    try:
        canonical = policy.check_host_write(cfg, run_dir)
        root = Path(str(canonical.exists_prefix_resolved or run_dir))
        resolved_vms = []
        for vm in vms or []:
            if not isinstance(vm, str) or not vm.strip():
                raise ValueError("VM identities must be non-empty strings")
            raw = vm.strip()
            if guestexec.GUID_RE.fullmatch(raw):
                ref = vmident.resolve(cfg, vm_id=raw)
            else:
                ref = vmident.resolve(cfg, vm_name=raw)
            vm_id = str(getattr(ref, "id", "") or "").strip()
            if not vm_id:
                raise ValueError(f"VM identity {vm!r} resolved without a GUID")
            resolved_vms.append(vm_id)
    except Exception as exc:  # noqa: BLE001 — classify, don't crash
        return {"ok": False, "error": f"run_dir or VM identity refused: {exc}",
                "error_class": "invalid"}
    ag = agent if agent is not None else current_agent()
    # The verifier store must stay OUTSIDE the run directory (issue #159
    # AC5): a store inside it would be written by the same run it witnesses.
    if evidenceverify.store_inside_run(cfg, root):
        return {"ok": False,
                "error": ("run_dir refused: the verifier store would be "
                          "inside the run directory; point state_db_path "
                          "elsewhere"),
                "error_class": "invalid"}
    # Serialize parent/name creation before the registry and artifact checks.
    with fsidentity.creation_lock(cfg, root) as creation:
        if fsidentity.has_root_barrier(cfg, root):
            return {"ok": False,
                    "error": "run_dir refused: an unresolved creation barrier blocks this root",
                    "error_class": "invalid"}
        created_root = not root.exists()
        creation_identity = None
        if created_root:
            try:
                root.parent.mkdir(parents=True, exist_ok=True)
                root.mkdir(exist_ok=False)
                creation_identity = creation.retain(root)
            except OSError as exc:
                return {"ok": False, "error": f"cannot create run dir: {exc}",
                        "error_class": "invalid"}
            except Exception as exc:
                return {"ok": False, "error": f"run_dir identity refused: {exc}",
                        "error_class": "invalid"}
        else:
            try:
                creation.bind_attempt(root)
            except Exception as exc:
                return {"ok": False, "error": f"run_dir identity refused: {exc}",
                        "error_class": "invalid"}
        attempt_id = uuid.uuid4().hex
        creation.set_run_id(attempt_id)
        cap_refused = False
        duplicate_root = False
        duplicate_run_id = ""
        with _RUNS_LOCK:
            open_count = sum(
                1 for r in _RUNS.values()
                if r.state in ("open", "closing", "initializing")
                and (r.agent == ag))
            cap_refused = open_count >= _MAX_OPEN_RUNS
            if not cap_refused:
                for r in _RUNS.values():
                    if (r.state in ("open", "closing", "initializing")
                            and r.run_dir == root):
                        duplicate_root = True
                        duplicate_run_id = r.run_id[:8]
                        break
        if cap_refused:
            if created_root and os.name == "posix":
                creation.note_cleanup_barrier()
                creation.note_aborted_attempt()
            return {
                "ok": False,
                "error": (
                    f"too many open evidence runs ({open_count} >= "
                    f"{_MAX_OPEN_RUNS} for a single agent); stop one with "
                    "hyperv_evidence_run_stop before starting another"),
                "error_class": "invalid",
            }
        if duplicate_root:
            return {
                "ok": False,
                "error": f"run_dir identity refused: already in use by run {duplicate_run_id}",
                "error_class": "invalid",
            }
        # Refuse any interrupted residue; never overwrite old artifacts.
        claim_attempted = False
        run_id = attempt_id
        identity = None

        def discard_claims():
            if identity is not None:
                if claim_attempted:
                    for claim in (evidenceverify._root_claim_path(cfg, root),
                                  evidenceverify._identity_claim_path(cfg, identity)):
                        evidenceverify._rollback_identity_claim(claim, run_id, identity)
                if not created_root:
                    creation.note_aborted_attempt()

        try:
            with fsidentity.retained_identity(
                    root) as (_handle, probe_identity, revalidate):
                path_claim = evidenceverify.find_run_by_dir(cfg, root)
                if path_claim is not None:
                    raise fsidentity.IdentityError(
                        f"evidence root identity has an existing path claim for {path_claim.get('run_id', 'another run')}")
                if (not isinstance(probe_identity, tuple)
                        or len(probe_identity) != 2
                        or any(not isinstance(part, str) or not part
                               for part in probe_identity)):
                    raise fsidentity.IdentityError(
                        "filesystem root identity is incomplete")
                holder = evidenceverify.identity_claim_holder(
                    cfg, probe_identity)
                if holder:
                    raise fsidentity.IdentityError(
                        f"run root identity is already claimed by {holder}")
                root_identity = probe_identity
                if (revalidate() != root_identity
                        or (creation_identity is not None
                            and creation_identity != root_identity)):
                    raise fsidentity.IdentityError(
                        "filesystem root identity was unstable")
                existing = sorted(p.name for p in root.iterdir())
                if existing:
                    return {"ok": False,
                            "error": "run_dir refused: already contains run artifacts: "
                                     + ", ".join(existing),
                            "error_class": "invalid"}
                identity = (str(root_identity[0]), str(root_identity[1]))
                run = _Run(run_id, root, ag, list(resolved_vms),
                           bool(video), identity)
                run.state = "initializing"
                creation.set_run_id(run_id)
                claim_attempted = True
                claimed, holder = evidenceverify.claim_root(
                    cfg, root, run_id, identity)
                if not claimed:
                    return {"ok": False,
                            "error": f"run_dir refused: claimed by {holder} (identity conflict)",
                            "error_class": "invalid"}
        except Exception as exc:
            discard_claims()
            return {"ok": False, "error": f"run_dir identity refused: {exc}",
                    "error_class": "invalid"}
        with _RUNS_LOCK:
            _RUNS[run_id] = run
        frames_created = False
        frames_identity = None
        child_cleanup_unproven = False
        run_record_created = False
        try:
            with fsidentity.acquire_identity(cfg, root, identity) as lease:
                lease.validate()
                frames = root / "frames"
                if os.name == "posix":
                    frames = lease.operation_path(frames)
                try:
                    frames.mkdir(exist_ok=False)
                    frames_created = True
                    if os.name == "posix":
                        info = os.stat("frames", dir_fd=lease.handle,
                                       follow_symlinks=False)
                        frames_identity = (str(info.st_dev), str(info.st_ino))
                    else:
                        frames_identity = fsidentity._child_identity(
                            lease.handle, root, "frames")
                    lease.validate()
                    evidenceverify.create_run(
                        cfg, run_id=run_id, run_dir=root, owner=ag,
                        vms=list(resolved_vms), video=bool(video), nonce=run.nonce,
                        identity=identity)
                    run_record_created = True
                    lease.validate()
                except Exception:
                    if frames_created and frames_identity is not None:
                        try:
                            fsidentity._remove_bound_empty_child(
                                lease.handle, root, "frames", identity,
                                frames_identity)
                        except (OSError, fsidentity.IdentityError):
                            child_cleanup_unproven = True
                    raise
        except Exception as exc:
            if child_cleanup_unproven:
                durable_run = (run_record_created
                               or evidenceverify.find_run(cfg, run_id) is not None)
                if os.name == "posix" or not created_root or not durable_run:
                    creation.note_cleanup_barrier()
                # Record the aborted attempt even when no durable run record
                # exists, so a pre-durable barrier stays discoverable and can be
                # resolved by recover_parked_root (review R21).
                creation.note_aborted_attempt()
            elif identity is not None:
                if created_root and creation._transition is not None:
                    creation._transition.abort()
                elif not created_root:
                    creation.note_aborted_attempt()
            if creation._transition is None:
                creation.note_aborted_attempt()
            discard_claims()
            with _RUNS_LOCK:
                _RUNS.pop(run_id, None)
            return {"ok": False, "error": f"cannot create run dir: {exc}",
                    "error_class": "invalid"}
        with _RUNS_LOCK:
            run.state = "open"
        creation.commit()
    warning = evidenceverify.store_warning(cfg)
    if warning:
        return {"ok": True, "run_id": run_id, "run_dir": str(root),
                "video": bool(video), "verifier_store_warning": warning}
    return {"ok": True, "run_id": run_id, "run_dir": str(root),
            "video": bool(video)}


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _json_safe(obj: Any) -> Any:
    """Replace non-finite floats (NaN/Inf) with None so json.dumps with
    allow_nan=False never emits invalid bare tokens (review F-010)."""
    if isinstance(obj, float):
        return obj if (obj == obj and obj not in
                       (float("inf"), float("-inf"))) else None
    if isinstance(obj, dict):
        return {k: _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v) for v in obj]
    return obj


@_identity_guard
def _maybe_video(run: _Run) -> dict | None:
    if not run.video:
        return None
    lease = fsidentity._ACTIVE_LEASE.get()
    if lease is None:
        raise fsidentity.IdentityError("video creation requires an active root lease")
    lease.validate()
    original_frames = sorted({run.run_dir / p for _s, _r, _t, p in run.frames
                              if lease.operation_path(run.run_dir / p).is_file()})
    frames = ([lease.operation_path(p) for p in original_frames]
              if os.name == "posix" else original_frames)
    if not frames:
        return None
    import shutil
    import subprocess

    if shutil.which("ffmpeg") is None:
        return {"video": None, "note": "ffmpeg not available"}
    out = lease.operation_path(run.run_dir / "evidence.mp4")
    # Per-step action markers (issue #131): the sidecar is written AND its
    # CONTENT is passed as ffmpeg output metadata BEFORE the output filename,
    # so the assembled video actually carries the markers (review R2-F4).
    # Fixed argv entries, no shell, no pathname-as-comment placeholder.
    markers = [{"seq": s, "role": r, "tool": t, "file": p.name}
               for s, r, t, p in sorted(run.frames)]
    marker_doc = json.dumps({"markers": markers}, ensure_ascii=False)
    marker_path = lease.operation_path(run.run_dir / "markers.json")
    lease.validate()
    # Retryable marker creation: a prior pre-seal attempt may have left our
    # marker. Reuse it when byte-identical; never clobber a differing artifact
    # (review R22).
    marker_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    marker_fd = None
    try:
        marker_fd = os.open(marker_path, marker_flags, 0o600)
    except FileExistsError:
        try:
            existing_marker = marker_path.read_text(encoding="utf-8")
        except OSError:
            raise
        if existing_marker != marker_doc:
            raise OSError("markers.json already exists with different content") from None
    if marker_fd is not None:
        try:
            with os.fdopen(marker_fd, "w", encoding="utf-8", closefd=False) as marker_file:
                marker_file.write(marker_doc)
                marker_file.flush()
                os.fsync(marker_file.fileno())
        except BaseException:
            if os.name == "posix":
                try:
                    os.unlink(marker_path)
                except OSError:
                    pass
            raise
        finally:
            os.close(marker_fd)
    lease.validate()
    # ffmpeg OPTION ORDER (final-critic C1): -metadata is an OUTPUT option and
    # MUST come AFTER every -i input and the filter, immediately before the
    # output filename. Placing it before the first -i makes real ffmpeg
    # refuse to open the inputs ("Option metadata cannot be applied to input
    # url") — the mocked C4 could not see that.
    argv = ["ffmpeg", "-y", "-framerate", "2"]
    for p in frames:
        argv += ["-i", str(p)]
    n = len(frames)
    if n == 1:
        argv += ["-map", "0:v"]
    else:
        # setpts paces the concatenated frames at 2 fps; without it the
        # concat output has microsecond timestamps and is ~40 ms long
        # regardless of frame count (final-critic R2-C4).
        chain = ("".join(f"[{i}:v]" for i in range(n))
                 + f"concat=n={n}:v=1:a=0,setpts=N/(2*TB)[outv]")
        argv += ["-r", "2", "-filter_complex", chain, "-map", "[outv]"]
    argv += ["-metadata", f"comment=action-markers:{marker_doc}", str(out)]
    out_fd = None
    child_fds: tuple[int, ...] = ()
    if os.name == "nt":
        # The retained lease denies root deletion; use relative child paths so
        # the process resolves them from its root-bound current directory.
        for frame_path in original_frames:
            relative = frame_path.relative_to(run.run_dir)
            argv[argv.index(str(frame_path))] = str(relative)
        argv[-1] = out.name
    if os.name == "posix":
        # The child reads frames and writes output through retained root fds.
        out_relative = Path("evidence.mp4")
        out_fd = os.dup(lease.handle)
        child_out = Path(f"/proc/self/fd/{out_fd}") / out_relative
        argv[-1] = str(child_out)
        # POSIX frame paths were already built once from the retained root at
        # the top of this function; keep those argv inputs unchanged.
        child_fds = (lease.handle, out_fd)
    # Fixed argv, no shell, sanitized child env (the spawn-site census
    # requires the literal `env=pswindows.child_env()` call at the site —
    # a local Name or an IfExp reads as uncompliant), bounded timeout.
    # Popen + explicit tree kill on timeout (review F-008): subprocess.run's
    # timeout kills only the direct ffmpeg child; filter chains can leave
    # grandchildren writing the output file, so taskkill /T takes the tree.
    if lease is not None:
        lease.validate()
    try:
        from . import pswindows

        popen_options: dict[str, Any] = {"stdout": subprocess.DEVNULL,
                                         "stderr": subprocess.DEVNULL}
        if os.name == "nt":
            popen_options["cwd"] = lease.operation_path(run.run_dir)
            popen_options["close_fds"] = False
        if child_fds:
            popen_options["pass_fds"] = child_fds
        # The spawn-site census requires the literal env=pswindows.child_env()
        # at the call, so env stays out of the options dict.
        proc = subprocess.Popen(argv, env=pswindows.child_env(),
                                **popen_options)
    except OSError:
        if out_fd is not None:
            os.close(out_fd)
            out_fd = None
        return {"video": None, "note": "ffmpeg invocation failed"}
    finally:
        if out_fd is not None:
            os.close(out_fd)
    try:
        proc.wait(timeout=120)
    except subprocess.TimeoutExpired:
        # taskkill /T /F returning 0 reports the whole tree terminated; the
        # bounded re-wait confirms the direct child exited. Every note states
        # only what was ESTABLISHED (review F-008 round-6).
        tree_dead = False
        try:
            tk = subprocess.run(
                ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                check=False, timeout=10, env=pswindows.child_env())
        except (OSError, subprocess.SubprocessError):
            tk = None
        if tk is not None and tk.returncode == 0:
            try:
                proc.wait(timeout=10)
                tree_dead = True
            except subprocess.TimeoutExpired:
                tree_dead = False
        child_dead = False
        if not tree_dead:
            try:
                proc.kill()
                proc.wait(timeout=5)
                child_dead = True
            except (OSError, subprocess.SubprocessError):
                child_dead = False
        if tree_dead:
            note = "ffmpeg timed out after 120s; tree killed"
        else:
            note = ("ffmpeg timed out after 120s; tree kill FAILED"
                    + ("; direct child killed" if child_dead else
                       "; direct child kill UNVERIFIED"))
        # The out path rides the failure result for diagnostics; stop_run
        # certifies the whole run dir and discloses the untrusted video via
        # this note (review round-10: narrowing the manifest contract to a
        # partial certification is an owner decision, recorded ASK).
        return {"video": None, "note": note, "out": str(run.run_dir / "evidence.mp4")}
    if lease is not None:
        lease.validate()
    if proc.returncode != 0:
        return {"video": None, "note": f"ffmpeg exited {proc.returncode}"}
    if not out.is_file():
        return {"video": None, "note": "ffmpeg produced no output file"}
    return {"video": str(run.run_dir / "evidence.mp4")}


def _drain(run: _Run, deadline_s: float = 5.0) -> int:
    """Wait for bound calls to append their lines; return the outstanding count."""
    deadline = time.monotonic() + deadline_s
    while True:
        with run.lock:
            outstanding = run.inflight
            if outstanding <= 0:
                return 0
        if time.monotonic() >= deadline:
            return outstanding
        time.sleep(0.01)


def _check_events(cfg: Any, run_id: str,
                  lines: list[dict]) -> list[str]:
    """Independently compare the journal with the durable admission records.

    Returns the admitted event ids; raises Incomplete on any contradiction,
    including malformed verifier records (review F-008): a seal must never be
    committed for a bundle the reader would reject.
    """
    reasons = list(evidenceverify.event_reasons(cfg, run_id, lines))
    bad = evidenceverify.bad_records(cfg, run_id)
    if bad:
        reasons.append("malformed verifier records: " + ", ".join(bad))
    if reasons:
        raise evidenceverify.Incomplete(reasons)
    return sorted(evidenceverify.admissions(cfg, run_id))


def _failure_from_verdict(verdict: dict, run_id: str) -> dict:
    reasons = [str(r) for r in (verdict.get("reasons") or [])] or [
        "the sealed bundle does not re-derive"]
    return {
        "ok": False,
        "verified": False,
        "run_id": run_id,
        "manifest_digest": str(verdict.get("manifest_digest") or ""),
        "error": "; ".join(reasons),
        "error_class": "evidence_incomplete",
        "reasons": reasons,
    }


def _result_from_seal(cfg: Any, run_doc: dict, seal: dict) -> dict:
    run_id = str(run_doc.get("run_id") or "")
    run_dir = Path(str(run_doc.get("run_dir") or ""))
    manifest_path = run_dir / "manifest.json"
    files = 0
    doc = evidenceverify.read_json_doc(manifest_path)
    if doc is not None and isinstance(doc.get("entries"), dict):
        files = len(doc["entries"])
    return {
        "ok": True,
        "verified": True,
        "run_id": run_id,
        "manifest": str(manifest_path),
        "manifest_path": str(manifest_path),
        "manifest_digest": str(seal.get("manifest_digest") or ""),
        "policy_version": str(
            seal.get("policy_version") or evidenceverify.POLICY_VERSION),
        "seal_generation": int(seal.get("seal_generation") or 0),
        "files": files,
    }


def _attest_sealed(cfg: Any, run_id: str, run_dir: Path, seal: dict) -> dict:
    """Re-derive an already sealed bundle before attesting it under an identity lease.

    The seal-exists path used to trust the seal alone, so a post-seal edit
    plus a deleted final result was reported verified (review F-003). Now the
    reader's own derivation decides, and the manifest is republished only when
    the reconstruction provably reproduces the committed digest.
    """
    run_doc = evidenceverify.find_run(cfg, run_id) or {
        "run_id": run_id, "run_dir": str(run_dir)}
    expected = evidenceverify._recorded_identity(run_doc)
    if expected is None:
        raise fsidentity.IdentityError(
            "legacy path-only evidence root identity record")
    with fsidentity.acquire_identity(cfg, run_dir, expected) as lease:
        verdict = evidenceverify.verify_sealed(cfg, run_doc)
        lease.validate()
        if not verdict.get("ok"):
            digest = str(seal.get("manifest_digest") or "")
            manifest_path = run_dir / "manifest.json"
            try:
                current = evidenceverify.read_bytes_bounded(manifest_path)
            except OSError:
                current = b""
            except ValueError:
                current = b""
            if hashlib.sha256(current).hexdigest() != digest:
                entries = evidenceverify.scan_run_dir(run_dir)
                candidate = evidenceverify.manifest_bytes(
                    run_id, int(seal.get("seal_generation") or 1),
                    [str(e) for e in seal.get("event_ids") or []], entries)
                if hashlib.sha256(candidate).hexdigest() == digest:
                    lease.validate()
                    evidenceverify.publish_manifest(manifest_path, candidate)
                    lease.validate()
                    verdict = evidenceverify.verify_sealed(cfg, run_doc)
    if not verdict.get("ok"):
        raise evidenceverify.Incomplete(
            verdict.get("reasons") or ["the sealed bundle does not re-derive"])
    lease.validate()
    result = _result_from_seal(cfg, run_doc, seal)
    residue = evidenceverify.ignored_residue(run_dir)
    if residue["names"]:
        result["ignored_verifier_residue"] = list(residue["names"])
    if residue["truncated"]:
        result["ignored_verifier_residue_truncated"] = True
    if residue["error"]:
        result["ignored_verifier_residue_error"] = residue["error"]
    lease.validate()
    return result


def _seal_and_publish(run_id: str, run_dir: Path, token: str) -> dict:
    """Verify the bundle independently, commit once, then publish.

    Raises evidenceverify.Incomplete when the bundle cannot be certified, and
    lets commit/final-record failures propagate to the caller. Reserved temp
    residue in the run root is excluded from attestation and disclosed, never
    deleted (F-009, Stage-B R4).
    """
    cfg = _get_config()
    document = evidenceverify.find_run(cfg, run_id)
    expected = evidenceverify._recorded_identity(document or {})
    if expected is None or os.path.normcase(os.path.realpath(
            str((document or {}).get("run_dir") or ""))) != os.path.normcase(
                os.path.realpath(str(run_dir))):
        raise fsidentity.IdentityError(
            "legacy or changed evidence root identity record")
    with fsidentity.acquire_identity(cfg, run_dir, expected) as lease:
        seal = evidenceverify.read_seal(cfg, run_id)
        if seal is not None:
            result = _attest_sealed(cfg, run_id, run_dir, seal)
        else:
            result = _seal_unsealed(run_id, run_dir, token, lease)
        lease.validate()
        return result


def _seal_unsealed(run_id: str, run_dir: Path, token: str,
                   lease: fsidentity.IdentityLease) -> dict:
    cfg = lease.cfg
    lease.validate()
    generation = evidenceverify.next_generation(cfg, run_id)
    entries = evidenceverify.scan_run_dir(run_dir)
    lease.validate()
    lines = evidenceverify.journal_lines(run_dir)
    repaired = evidenceverify.repair_outcomes(cfg, run_id, lines)
    event_ids = _check_events(cfg, run_id, lines)
    candidate = evidenceverify.manifest_bytes(
        run_id, generation, event_ids, entries)
    digest = hashlib.sha256(candidate).hexdigest()
    evidenceverify.stage_candidate(cfg, run_id, generation, candidate)
    lease.validate()
    committed = evidenceverify.commit_seal(
        cfg, run_id, generation=generation, manifest_digest=digest,
        event_ids=event_ids, finalizer_token=token)
    if committed is None:
        raise evidenceverify.Incomplete(["the seal commit returned no reference"])
    if str(committed.get("manifest_digest") or "") != digest:
        raise evidenceverify.Incomplete(
            ["the committed digest differs from the staged candidate"])
    lease.validate()
    evidenceverify.publish_manifest(run_dir / "manifest.json", candidate)
    result = _result_from_seal(
        cfg, {"run_id": run_id, "run_dir": str(run_dir)}, committed)
    if repaired:
        result["repaired_events"] = len(repaired)
    residue = evidenceverify.ignored_residue(run_dir)
    if residue["names"]:
        result["ignored_verifier_residue"] = list(residue["names"])
    if residue["truncated"]:
        result["ignored_verifier_residue_truncated"] = True
    if residue["error"]:
        result["ignored_verifier_residue_error"] = residue["error"]
    lease.validate()
    return result


def _recover_pending(cfg: Any, doc: dict, agent: str | None) -> dict:
    """Fresh-process finalizer for a run whose close never completed.

    The in-memory registry is gone after a restart, so the admission records
    on disk are the witnesses: verify them, commit the seal exactly once, and
    publish. Admission for this run stays closed. A run that already sealed is
    re-derived before its result is attested (review F-003).
    """
    try:
        run_id = evidenceverify.validate_run_id(doc.get("run_id"))
    except ValueError:
        return {"ok": False,
                "error": "the durable run record carries an invalid run_id",
                "error_class": "invalid"}
    run_dir = Path(str(doc.get("run_dir") or ""))
    token = uuid.uuid4().hex
    identity = evidenceverify._recorded_identity(doc)
    if identity is None:
        return {"ok": False, "verified": False,
                "error": "legacy path-only evidence root identity record",
                "error_class": "invalid"}
    try:
        with fsidentity.acquire_identity(cfg, run_dir, identity):
            claimed = evidenceverify.take_close_claim_leased(cfg, run_id, token)
    except fsidentity.LockContention:
        claimed = False
    if not claimed:
        try:
            final = evidenceverify.wait_for_final_leased(cfg, run_id, timeout=10.0)
        except fsidentity.LockContention:
            final = None
        if final is not None:
            try:
                with fsidentity.acquire_identity(cfg, run_dir, identity):
                    verdict = evidenceverify.verify_sealed(
                        cfg, {"run_id": run_id, "run_dir": str(run_dir)},
                        enforce_containment=False)
            except fsidentity.LockContention:
                final = None
            else:
                if verdict.get("ok"):
                    return final
                return _failure_from_verdict(verdict, run_id)
        return {"ok": False, "error": "another finalizer is active",
                "error_class": "finalize_in_progress", "retryable": True,
                "retry_after_ms": 1000}
    return _recover_pending_claimed(cfg, doc, agent, run_id, run_dir, token)


def _journal_tool_by_frame(run_dir: Path) -> dict[str, str]:
    """Map each captured frame filename to the tool that produced it, read from
    the durable journal. Used only to restore the video marker's tool field on a
    pre-marker recovery retry (review R23). An unreadable journal leaves the map
    empty; the tool is metadata, so the frames still recover."""
    tool_by_name: dict[str, str] = {}
    try:
        for line in evidenceverify.journal_lines(run_dir):
            tool = str(line.get("tool") or "")
            for key in ("pre_frame_path", "post_frame_path"):
                frame = line.get(key)
                if frame:
                    tool_by_name[Path(str(frame)).name] = tool
    except evidenceverify.Incomplete:
        pass
    return tool_by_name


def _reconstruct_video_run(doc: dict, run_dir: Path, agent: str | None,
                           run_id: str) -> _Run:
    """Rebuild a video-capable run from durable state for a recovery retry.

    The in-memory registry is gone. When the first pre-seal attempt already
    wrote markers.json, its frame list is recovered from that sidecar so the
    retry reproduces the identical marker document and reuses the existing
    marker instead of clobbering it (review R22). When the failure happened
    BEFORE the marker was written, the frames directory is the durable source:
    each frame filename encodes its sequence and role and the journal maps each
    frame to its tool, so the retry still assembles the requested video instead
    of sealing without it (review R23).
    """
    identity = evidenceverify._recorded_identity(doc) or ("", "")
    run = _Run(run_id, run_dir, agent, [], bool(doc.get("video")), identity)
    marker_path = run_dir / "markers.json"
    if marker_path.is_file():
        try:
            markers = json.loads(
                marker_path.read_text(encoding="utf-8")).get("markers")
        except (OSError, ValueError, AttributeError):
            markers = None
        if isinstance(markers, list):
            run.frames = [(int(m["seq"]), str(m["role"]), str(m["tool"]),
                           Path("frames") / str(m["file"]))
                          for m in markers if isinstance(m, dict)
                          and {"seq", "role", "tool", "file"} <= m.keys()]
        if run.frames:
            return run
    # markers.json absent or unusable: recover the frame list from the frames
    # directory, the durable source written at capture time (review R23).
    tool_by_name = _journal_tool_by_frame(run_dir)
    frames_dir = run_dir / "frames"
    if frames_dir.is_dir():
        for p in sorted(frames_dir.iterdir()):
            if p.suffix != ".png":
                continue
            parts = p.name[:-4].split("-")
            if len(parts) != 3 or not parts[0].isdigit():
                continue
            seq, _call_id, role = parts
            run.frames.append((int(seq), role, tool_by_name.get(p.name, ""),
                               Path("frames") / p.name))
    return run


def _recover_pending_claimed(cfg: Any, doc: dict, agent: str | None,
                             run_id: str, run_dir: Path, token: str) -> dict:
    heartbeat = evidenceverify.ClaimHeartbeat(cfg, run_id, token, leased=True)
    heartbeat.start()
    try:
        with fsidentity.acquire_identity(cfg, run_dir,
                                         evidenceverify._recorded_identity(doc)):
            # A pre-seal failure can leave the video marker and frames on disk
            # without a seal. Re-assemble the video on retry so the public stop
            # retry does not silently drop it (review R22).
            video = None
            if doc.get("video") and evidenceverify.read_seal(cfg, run_id) is None:
                video = _maybe_video(
                    _reconstruct_video_run(doc, run_dir, agent, run_id))
            result = _seal_and_publish(run_id, run_dir, token)
            if video:
                result.update(video)
            if not evidenceverify.claim_is_current(cfg, run_id, token):
                return {"ok": False, "error": "the finalizer claim was taken over",
                        "error_class": "finalize_in_progress", "retryable": True}
            evidenceverify.release_root(cfg, run_dir, run_id)
            evidenceverify.write_final(cfg, run_id, result)
        return result
    except evidenceverify.Incomplete as exc:
        return {"ok": False, "verified": False, "run_id": run_id,
                "error": "; ".join(exc.reasons),
                "error_class": "evidence_incomplete", "reasons": exc.reasons}
    except fsidentity.IdentityError:
        raise
    except Exception as exc:  # noqa: BLE001 - a retry can finish it
        return {"ok": False, "run_id": run_id,
                "error": f"evidence recovery failed: {exc}",
                "error_class": "evidence_finalize_failed", "retryable": True}
    finally:
        heartbeat.stop()
        evidenceverify.release_close_claim(cfg, run_id, token)


def _stop_refusal_envelope(function):
    """Keep identity and legacy-record failures inside the stop API contract."""
    @functools.wraps(function)
    def wrapped(*args, **kwargs):
        run_id = args[0] if args else kwargs.get("run_id", "")
        try:
            return function(*args, **kwargs)
        except fsidentity.IdentityError as exc:
            return {"ok": False, "verified": False, "run_id": run_id,
                    "error": f"run_dir identity refused: {exc}",
                    "error_class": "invalid"}
        except ValueError as exc:
            return {"ok": False, "verified": False, "run_id": run_id,
                    "error": f"evidence finalization refused: {exc}",
                    "error_class": "invalid"}
    return wrapped


@_stop_refusal_envelope
def stop_run(run_id: str, *, agent: str | None = None) -> dict:
    """Close an evidence run through ONE durable finalizer.

    Issue #159: closing cuts admission off permanently, a second close returns
    the first finalizer's result (or waits), and a complete result exists only
    after an independent verifier commits its reference to the verifier store.
    """
    try:
        evidenceverify.validate_run_id(run_id)
    except ValueError:
        # The run id is a path component in the verifier store: anything that
        # is not a generated id is refused before any join (review F-001).
        return {"ok": False, "error": f"unknown run_id {run_id!r}",
                "error_class": "invalid"}
    ag = agent if agent is not None else current_agent()
    with _RUNS_LOCK:
        run = _RUNS.get(run_id)
    if run is None:
        cfg = _get_config()
        doc = evidenceverify.find_run(cfg, run_id)
        if doc is None:
            return {"ok": False, "error": f"unknown run_id {run_id!r}",
                    "error_class": "invalid"}
        owner = doc.get("owner")
        if owner is not None and owner != ag:
            return {"ok": False, "error": f"unknown run_id {run_id!r}",
                    "error_class": "invalid"}
        final = evidenceverify.read_final(cfg, run_id)
        if final is not None:
            # A cached result is success only after claim release also verifies
            # complete. It is safe to call repeatedly after full release.
            try:
                evidenceverify.release_root(
                    cfg, Path(str(doc.get("run_dir") or "")), run_id)
            except Exception as exc:  # noqa: BLE001 - recovery remains retryable
                return {"ok": False, "run_id": run_id,
                        "error": f"evidence root release failed: {exc}",
                        "error_class": "evidence_finalize_failed",
                        "retryable": True}
            if evidenceverify.verify_sealed(
                    cfg, doc, enforce_containment=False).get("ok"):
                return final
        return _recover_pending(cfg, doc, ag)
    if run.agent != ag:
        if ag is None and run.agent is not None:
            # Preserve the legacy direct-call behavior without allowing an
            # explicit foreign agent to close another owner's run.
            try:
                with fsidentity.acquire_identity(
                        _get_config(), run.run_dir, run.root_identity):
                    pass
            except fsidentity.IdentityError as exc:
                return {"ok": False, "verified": False, "run_id": run_id,
                        "error": f"run_dir identity refused: {exc}",
                        "error_class": "invalid"}
        return {"ok": False, "error": f"unknown run_id {run_id!r}",
                "error_class": "invalid"}
    # Close admission permanently: once finalization begins there is no path
    # that re-opens it, so the admission set a retry verifies is the original.
    with _RUNS_LOCK:
        if run.state == "open":
            run.state = "closing"
    cfg = _get_config()
    token = uuid.uuid4().hex
    try:
        claimed = evidenceverify.take_close_claim_leased(cfg, run_id, token)
    except fsidentity.LockContention:
        # A competing finalizer holds the identity lease; use the existing
        # wait path rather than writing a close claim without one.
        claimed = False
    if not claimed:
        final = evidenceverify.wait_for_final_leased(cfg, run_id)
        if final is not None:
            with _RUNS_LOCK:
                _RUNS.pop(run_id, None)
            # A cached result is returned only while it still re-derives
            # (Stage-B R6): a tampered bundle gets an explicit failure and a
            # retry enters the repair path.
            verdict = evidenceverify.verify_sealed(
                cfg, {"run_id": run_id, "run_dir": str(run.run_dir)},
                enforce_containment=False)
            if verdict.get("ok"):
                return final
            return _failure_from_verdict(verdict, run_id)
        # No final: keep the live registry entry (with its in-flight count) so
        # a retry drains again instead of sealing behind a still-running call
        # (Stage-B R6).
        return {"ok": False, "error": "another finalizer is active",
                "error_class": "finalize_in_progress", "retryable": True,
                "retry_after_ms": 1000}
    heartbeat = evidenceverify.ClaimHeartbeat(cfg, run_id, token, leased=True)
    heartbeat.start()
    try:
        while True:
            # Bound calls need the exclusive root lease to finish. Drain before
            # taking it, then re-check while leased before sealing.
            outstanding = _drain(run)
            if outstanding:
                return {"ok": False,
                        "error": (f"journal drain timed out with {outstanding} "
                                  "call(s) still open; retry run_stop after they "
                                  "finish"),
                        "error_class": "journal_drain_timeout",
                        "retryable": True, "retry_after_ms": 1000,
                        "outstanding": outstanding}
            with fsidentity.acquire_identity(
                    cfg, run.run_dir, run.root_identity) as lease:
                with run.lock:
                    outstanding = run.inflight
                if outstanding:
                    continue
                if run.append_failed:
                    raise evidenceverify.Incomplete(
                        ["journal append failed for a bound call; the record is incomplete"])
                seal_before = evidenceverify.read_seal(cfg, run_id)
                video = None if seal_before is not None else _maybe_video(run)
                lease.validate()
                if not evidenceverify.claim_is_current(cfg, run_id, token):
                    return {"ok": False, "error": "the finalizer claim was taken over",
                            "error_class": "finalize_in_progress", "retryable": True}
                result = _seal_and_publish(run_id, run.run_dir, token)
                if video:
                    result.update(video)
                lease.validate()
                if not evidenceverify.claim_is_current(cfg, run_id, token):
                    return {"ok": False, "error": "the finalizer claim was taken over",
                            "error_class": "finalize_in_progress", "retryable": True}
                evidenceverify.release_root(cfg, run.run_dir, run_id)
                evidenceverify.write_final(cfg, run_id, result)
                with run.lock:
                    run.state = "closed"
                with _RUNS_LOCK:
                    _RUNS.pop(run_id, None)
                return result
    except evidenceverify.Incomplete as exc:
        # The durable admission records stay for a retry (a later close takes
        # the fresh-process path), but the in-memory entry must not count
        # against the open-run cap forever (final-critic FC-1).
        with _RUNS_LOCK:
            _RUNS.pop(run_id, None)
        return {"ok": False, "verified": False, "run_id": run_id,
                "error": "; ".join(exc.reasons),
                "error_class": "evidence_incomplete", "reasons": exc.reasons}
    except fsidentity.IdentityError:
        raise
    except Exception as exc:  # noqa: BLE001 - the durable records allow a retry
        with _RUNS_LOCK:
            _RUNS.pop(run_id, None)
        return {"ok": False, "run_id": run_id,
                "error": f"evidence finalization failed: {exc}",
                "error_class": "evidence_finalize_failed", "retryable": True}
    finally:
        heartbeat.stop()
        evidenceverify.release_close_claim(cfg, run_id, token)


def verify_run(run_dir: str, *, admin: bool = False) -> dict:
    """Fresh authorized reader for a sealed evidence run (issue #159).

    Re-derives the bundle from bytes and the durable admission records; it
    never trusts the run directory's own manifest digest. The caller identity
    is the authenticated agent context, never a caller-supplied argument; an
    unrestricted configuration is the server's administrative bypass, and
    ``admin`` is the local-CLI authority.
    """
    cfg = _get_config()
    if not str(run_dir or "").strip():
        return {"ok": False, "verified": False, "run_id": "",
                "manifest_digest": "", "reasons": ["run_dir is required"]}
    if evidenceverify.store_inside_run(cfg, run_dir):
        return {"ok": False, "verified": False, "run_id": "",
                "manifest_digest": "",
                "reasons": ["the verifier store is inside the run directory"]}
    doc = evidenceverify.find_run_by_dir(cfg, run_dir)
    if doc is None:
        return {"ok": False, "verified": False, "run_id": "",
                "manifest_digest": "",
                "reasons": ["no durable run record for this directory"]}
    owner = doc.get("owner")
    caller = current_agent()
    authorized = admin or bool(getattr(cfg, "unrestricted", False))
    if not authorized and (owner or None) != (caller or None):
        return {"ok": False, "verified": False,
                "run_id": str(doc.get("run_id") or ""),
                "manifest_digest": "",
                "reasons": ["caller is not the run owner"]}
    identity = evidenceverify._recorded_identity(doc)
    if identity is None:
        return {"ok": False, "verified": False,
                "run_id": str(doc.get("run_id") or ""),
                "manifest_digest": "",
                "reasons": ["legacy path-only evidence root identity record is not accepted"]}
    try:
        enforce_containment = not admin or bool(
            getattr(cfg, "host_write_roots", None))
        with fsidentity.acquire_identity(
                cfg, run_dir, identity,
                enforce_containment=enforce_containment) as lease:
            verdict = evidenceverify.verify_sealed(
                cfg, doc, enforce_containment=enforce_containment,
                authorize=enforce_containment)
            if enforce_containment:
                from . import policy

                policy.check_host_write(cfg, str(run_dir))
            lease.validate()
    except Exception as exc:
        verdict = {"ok": False, "verified": False,
                   "run_id": str(doc.get("run_id") or ""),
                   "manifest_digest": "",
                   "reasons": [f"evidence root identity refusal: {exc}"]}
    warning = evidenceverify.store_warning(cfg)
    if warning:
        verdict["verifier_store_warning"] = warning
    return verdict

