"""Host-side VM console observation and input via Hyper-V WMI.

Transport selection (issue #45): every public operation runs over the
in-process WMI backend (``wmiconsole``, optional pywin32 dependency — zero
powershell.exe spawns per call) when it is available and can serve the
target, and over the generated-PowerShell transport below otherwise
(automatic fallback, including a remote Hyper-V host whose DCOM endpoint is
unreachable — the WS-Man hop composes exactly as before). A WMI METHOD
failure (or a mid-op backend unavailability) is a structured error and is
never retried through PowerShell so input can never double-send. Every
SUCCESSFUL result reports a per-call ``timings`` breakdown (failure
envelopes carry the standard error shape without timings), and the
image-returning operations additionally carry the issue-#20 ``timing``
block — ``lock_wait_ms``, ``ps_ms``, ``ps_spawns``, ``total_ms`` plus the
three guest marker keys (``ps_startup_ms``, ``psdirect_session_ms``,
``guest_ms``), null when no marker was emitted; the WMI
transport additionally has no per-call COM timeout — a hung provider
blocks that VM's operations until it returns, where the PowerShell
transport's child process is killed at its timeout.

One process per call (issue #18): the PowerShell transport folds the VM
resolution, the device/head lookups and the operation into ONE script per
call. The prelude binds ``$vmTarget`` — the PR #4 resolver embedded for
by-name callers, the validated GUID preamble for by-id callers — and the
script emits its metadata (``VMID=``, ``HEAD=``, ``SIZES=``/``USED=``,
``ATTEMPTED=``, ``HEADX=``/``HEADY=``, ``RC=``/``CHUNK=``,
``STOP=``/``POLLS=``/``HASH=``, ``FRAME=``) as KEY=value stdout lines ahead
of the payload JSON. Chunked keyboard input loops inside the script (typed
text rides stdin as base64 lines; scancodes ride in the script), the
screenshot fallback chain loops its de-duplicated size list in the script,
and the mouse lookup is scoped to the VM with a ``SystemName`` key filter,
selecting ``Msvm_SyntheticMouse`` only when its documented ``EnabledState`` is
2 (supported), ``Msvm_Ps2Mouse`` before dispatch when the synthetic device is
absent or reports ``EnabledState`` 3 (guest does not support it), and failing
closed on an unexpected state before dispatch. No synthetic failure is replayed
through PS/2. A by-id
call resolves host-side first, because policy must run on the GUID's
resolved name before any guest mutation — so by-id starts two processes
(resolve + folded op) and by-name starts exactly one. The one exception is
``capture_sequence``: it has no payload to carry between frames, so each
frame is its own self-contained folded process (``count`` processes by
name, ``count + 1`` by id).

All operations target root\\virtualization\\v2 WMI objects — independent of
VMConnect windows, the host foreground window, guest login, and guest
networking. Verified against the live host (see tasks/console-controller
probes):

  - Screenshot: Msvm_VirtualSystemManagementService.GetVirtualSystemThumbnailImage
    takes TargetSystem/WidthPixels/HeightPixels (parameter is TargetSystem —
    there is no Vm parameter on this build). Returns ReturnValue UInt32
    (0 = success) plus ImageData of length w*h*2 + 4: an opaque 4-byte prefix
    followed by little-endian RGB565 pixels. Any other length is a structured
    error — a corrupt image is never returned as success.
  - Keyboard: Msvm_Keyboard associated to the VM (association works directly).
    TypeText(AsciiText), TypeKey(KeyCode:UInt32), TypeScancodes(UInt8Array),
    PressKey/ReleaseKey(KeyCode:UInt32), TypeCtrlAltDel.
  - Mouse: Msvm_SyntheticMouse selected by its SystemName key (a
    CIM_LogicalDevice key whose value is the VM's Msvm_ComputerSystem Name) —
    a direct class query keeps the derived type, whose methods
    SetAbsolutePosition(HorizontalPosition:SInt32, VerticalPosition:SInt32),
    ClickButton(ButtonIndex:UInt32), SetButtonState(ButtonIndex, IsDown),
    GetButtonState(ButtonIndex), SetScrollPosition(ScrollPositionDelta) are
    invokable. EnabledState=2 means the guest supports the synthetic mouse;
    state=3 means it does not. On absence or state=3, button, scroll and
    click-at-current-position select Msvm_Ps2Mouse before dispatch (PS/2 uses
    ButtonState rather than IsDown and a sint8 scroll delta), while null or
    other states fail closed without input. A failed synthetic call is never
    replayed through PS/2. Absolute positioning has no PS/2 equivalent, so
    positional ops require a supported synthetic mouse and report a structured
    error instead of acting. Single-op and run_sequence results disclose
    mouse_device, mouse_fallback_reason and synthetic_return_value on success.
  - Coordinate mapping: the thumbnail is a scaled snapshot of the display
    head; mouse coordinates are in head space (Msvm_VideoHead
    CurrentHorizontal/VerticalResolution). A capture whose aspect differs
    from the head's is LETTERBOXED (black bands), so the metadata carries
    ``content_rect`` — [left, top, right, bottom] (right/bottom exclusive) of
    the non-letterbox pixels, derived from the capture geometry against the
    head resolution at capture time (live-calibrated floor model; absent when
    the head is unknown). Frame-space inputs map through that rect when one
    is cited (a click inside a band is refused — a band point has no
    head-space meaning); otherwise they scale by head/frame — in the
    PowerShell script, with the same rounding and clamping as the Python
    reference _scale_to_head — and when neither frame dims nor head
    resolution are available the tools error instead of clicking somewhere
    unverified.

WinPE / MDT note: screenshots and input work from firmware through WinPE —
PowerShell Direct is unavailable there by design. Tool results return IMAGES
plus frame hashes for visual interpretation; no OCR text is ever invented.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import itertools
import json
import math
import operator
import os
import re
import secrets
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
from typing import Any

from PIL import Image as PILImage
from PIL import features as _PILFeatures

from . import auditlog, guestexec, leases, policy, pswindows, vmident, vmlocks, wmiconsole
from . import timing as timing_mod
from .config import Config

_WMI_NS = "root\\virtualization\\v2"

# ---------------------------------------------------------------------------
# host-side name->GUID hint map (issue #77)
#
# The folded one-process transport (issue #18) resolves a by-name caller
# INSIDE the op script, so the host does not know the GUID before the spawn
# and the console-input lock key used to be the caller-supplied name — which
# split the exclusion namespace against every by-id caller. The hint map
# closes that without giving back the one-process property: every op whose
# stdout already carries a `VMID=` line feeds it, and a hinted by-name call
# locks on the GUID and embeds an in-script identity guard that fails closed
# BEFORE any input when the live resolution disagrees (the stale-hint
# invalidation rule — the guard plus refresh, never a TTL guess). With no
# hint the call stays name-keyed until a feeding read/sequence operation
# supplies one: raw input scripts neither emit nor parse VMID, so an
# input-only by-name caller stays unhinted (disclosed residual, tracked in
# the _input_lock docstring). Hints are process-local host-derived facts (a
# GUID and the name that produced it — no secrets), bounded, and never
# trusted for action: only the in-script compare against the live $vmTarget
# decides identity.
# ---------------------------------------------------------------------------

#: unlock verification poll bounds (PR-144 review BASE-03): a slow logon
#: keeps LogonUI up through Welcome long after the password was accepted,
#: so the post-submit check polls the lock state up to this deadline
#: instead of taking one fixed-sleep sample.
_UNLOCK_VERIFY_DEADLINE_S = 15.0
_UNLOCK_VERIFY_INTERVAL_S = 1.5

_HINT_CAP = 512
_NAME_GUID_HINTS: dict[str, str] = {}
#: names whose unknown->known transition already ran the registry re-key
#: scan (PRR-013); maintained under _HINT_LOCK and re-armed when the hint
#: map evicts (or swaps out) the name.
_HINTS_LEARNED: set[str] = set()
_HINT_LOCK = threading.Lock()


def note_name_guid_hint(vm_name: str, guid: str) -> None:
    """Record a host-side name->GUID hint (no spawn, no guest effect).

    Called by every consumer of a folded script's `VMID=` stdout line and
    available as a seam for hosts that already know the mapping. The GUID is
    shape-validated; an invalid or empty value is ignored, never stored.

    Learning a pairing also canonicalizes the capture-citation/input ledger
    (issue #126, R4-02): every capture record still keyed by the NAME moves
    to the GUID key preserving its sequence number and metadata — and state-
    read receipts (issue #140) migrate under the SAME rule with the seq
    PRESERVED (re-stamping a receipt during migration would forge freshness
    across the hint transition; the #140 contract's stale-after-migration
    negative pins it), and the
    per-VM last-input high-water mark takes max(name-keyed, guid-keyed) under
    the GUID key — so a name-keyed capture registered before the hint existed
    stays citable by a click that now locks and keys on the GUID. The
    registry-wide re-key scan runs ONLY on a name's newly-learned transition
    (PRR-013): after the first learn every ledger mutation keys on the GUID,
    so a re-note finds no name-keyed records and the skipped scan is a no-op
    by construction. Lock order is hint-lock BEFORE ledger-lock everywhere
    (the ledger mutators resolve their key under the held hint lock and
    mutate the ledger inside it — one atomic chain, PRR-005).
    """
    try:
        guid = guestexec.validate_vm_guid(guid).lower()
    except ValueError:
        return
    if not vm_name or not vm_name.strip():
        return
    key = vm_name.strip().casefold()
    with _HINT_LOCK:
        newly_learned = (
            key not in _HINTS_LEARNED or key not in _NAME_GUID_HINTS)
        _HINTS_LEARNED.add(key)
        _NAME_GUID_HINTS.pop(key, None)
        _NAME_GUID_HINTS[key] = guid
        while len(_NAME_GUID_HINTS) > _HINT_CAP:
            evicted = next(iter(_NAME_GUID_HINTS))
            _NAME_GUID_HINTS.pop(evicted)
            _HINTS_LEARNED.discard(evicted)
        if key != guid:
            with _LEDGER_LOCK:
                if newly_learned:
                    stale_keys = [
                        k for k, record in _CAPTURE_REGISTRY.items()
                        if record["vm_key"] == key]
                    for k in stale_keys:
                        record = _CAPTURE_REGISTRY.pop(k)
                        record["vm_key"] = guid
                        _CAPTURE_REGISTRY[(guid, k[1])] = record
                    # Issue #140: receipts migrate under the SAME rule —
                    # preserve the recorded seq (a re-stamped migration would
                    # silently make a pre-input receipt look fresh after the
                    # hint is learned; the #140 spec's stale-after-migration
                    # negative pins this), re-key onto the GUID tuple.
                    stale_receipts = [
                        k for k, record in _STATE_RECEIPT_REGISTRY.items()
                        if record["vm_key"] == key]
                    for k in stale_receipts:
                        record = _STATE_RECEIPT_REGISTRY.pop(k)
                        record["vm_key"] = guid
                        _STATE_RECEIPT_REGISTRY[(guid, k[1])] = record
                if key in _LAST_INPUT_SEQ:
                    prior = _LAST_INPUT_SEQ.pop(key)
                    if prior > _LAST_INPUT_SEQ.get(guid, 0):
                        _LAST_INPUT_SEQ[guid] = prior
                if key in _LAST_INPUT_TS:
                    prior_ts = _LAST_INPUT_TS.pop(key)
                    if prior_ts > _LAST_INPUT_TS.get(guid, 0.0):
                        _LAST_INPUT_TS[guid] = prior_ts
                # Issue #152 review F-002: the heartbeat registry is keyed by
                # the same volatile ledger key; a name learned mid-flight must
                # migrate the live chain or disable/status orphan it. Lock
                # order is hint lock BEFORE HB lock (same as the ledger chain).
                with _HB_LOCK:
                    hb = _HEARTBEATS.pop(key, None)
                    if hb is not None:
                        prior_hb = _HEARTBEATS.get(guid)
                        if prior_hb is not None:
                            prior_hb.stop()
                        _HEARTBEATS[guid] = hb


# ---------------------------------------------------------------------------
# capture-citation registry + input ledger (issues #125/#126)
#
# The commit guard's freshness leg is implemented over a scoped IN-PROCESS
# ledger: ONE module-level monotonic counter orders capture registrations and
# console-input dispatches, so "fresh" means "no input was dispatched THROUGH
# THIS SERVER PROCESS since the capture". The guard's other leg — the live
# frame hash read inside the locked region at click time — is
# transport-fresh and process-independent (it reads the actual pixels), so a
# cross-process input that changed anything visible still refuses. The
# residual window (another server process dispatched input that left the
# pixels unchanged) is a DISCLOSED, SCOPED LIMITATION; the refusals name the
# per-server-process scope. Shared-state (statestore v5) follow-up is raised
# separately. Every capture the module returns auto-registers at completion
# INSIDE the per-VM input lock — except capture_sequence's per-frame
# registrations on BOTH legs (each registers when its frame returns, outside
# the input lock, per plan F1c) — and every input op bumps once its dispatch
# is decided (a refused/never-dispatched input never bumps; a timed-out leg
# does — delivery is then unknowable, so the conservative answer is stale;
# run_sequence's folded transport bumps AFTER its result is parsed — both
# INSIDE the held console input lock, so the bump lands before the lock
# releases (review round 2, PRR-017: a parse outside the lock opened a
# freshness window) — only for a plan with input steps that was not refused
# by the in-script preconditions (a wait-only or precondition-refused plan
# dispatched nothing and must not stale a later guard, PRR-017).
#
# Registry shape (PRR-006/016): keyed by the tuple (vm_key, frame_hash) so
# two VMs with pixel-identical frames (login screens, black consoles) keep
# independent records, capped at _REGISTRY_CAP entries with FIFO eviction
# (a re-registration refreshes its entry, mirroring the hint map's recency
# rule). Key resolution is ATOMIC with the mutation (PRR-005): the mutators
# resolve the ledger key under the held hint lock and mutate the ledger
# inside it — the established hint-lock BEFORE ledger-lock order — so a
# concurrent note_name_guid_hint re-key cannot orphan a registration or a
# bump under the pre-hint name.
# ---------------------------------------------------------------------------

_LEDGER_LOCK = threading.Lock()
_LEDGER_SEQ = itertools.count(1)
#: registry entry cap (PRR-016): bounded like the hint map (_HINT_CAP), with
#: the same FIFO eviction of the oldest insertion.
_REGISTRY_CAP = 512
#: (vm_key, frame_hash) -> {"seq", "vm_key", "head_resolution",
#: "content_rect", "frame_size", "shaped"}; the LAST registration of a hash
#: for a VM wins, and the oldest entries evict at the cap.
_CAPTURE_REGISTRY: dict[tuple[str, str], dict] = {}
#: vm key -> the highest input-dispatch sequence number seen for that VM.
_LAST_INPUT_SEQ: dict[str, int] = {}
#: (vm_key, receipt_id) -> {"seq", "vm_key"}: UIA state-read receipts minted
#: by record_state_read (issue #140, the #126 commit guard's second
#: verification channel). Draws sequence numbers from the SAME _LEDGER_SEQ
#: total order as captures and input bumps, so the guard's freshness rule —
#: a citation is verified only when its seq is later than the VM's last
#: input-dispatch seq — compares like with like (PRR-005 lesson: separate
#: counters are incomparable domains). Tuple-keyed like the capture registry
#: (PRR-006): a receipt belongs to ONE VM; FIFO-capped at _REGISTRY_CAP
#: (#126 ASK-2 final polarity: a bounded registry whose eviction is
#: fail-closed — an evicted citation refuses as unknown, never a wrong
#: click). NOTE: unlike a capture, a receipt carries NO pixel domain and
#: the receipt channel takes NO live-frame re-check leg: its freshness leg
#: is ledger-ordering only, per-server-process (#126 ASK-1 final).
_STATE_RECEIPT_REGISTRY: dict[tuple[str, str], dict] = {}
#: vm key -> console-module time.monotonic() at the LAST input dispatch
#: (issue #133, the input_idle_s measure). Stamped at the SAME points as
#: _LAST_INPUT_SEQ inside record_console_input, so "the ledger bumped" and
#: "idle reset" never diverge; a refused/never-dispatched input neither.
#: reset_input_ledger MUST clear it (the #140 per-VM-registry class rule).
_LAST_INPUT_TS: dict[str, float] = {}


def _ledger_key_unlocked(vm_name: str, vm_id: str) -> str:
    """The ledger key computation, called with _HINT_LOCK held (the hint
    read is then a plain dict lookup): the GUID when one is known (an
    explicit vm_id, or a host-side name->GUID hint), else the casefolded
    name. Casefolded on BOTH branches (PRR-037) so a non-ASCII VM name
    canonicalizes one way on the cold by-name path too."""
    if vm_id:
        return vm_id.strip().casefold()
    name = (vm_name or "").strip()
    if not name:
        return ""
    hint = _NAME_GUID_HINTS.get(name.casefold())
    if hint:
        return hint
    return name.casefold()


def _ledger_key(vm_name: str, vm_id: str) -> str:
    """The canonical per-VM ledger key: the GUID when one is known (an
    explicit vm_id, or a host-side name->GUID hint), else the casefolded
    name. Read-only callers resolve here (hint lock only); the MUTATORS
    resolve the key and mutate the ledger as ONE atomic hint->ledger chain
    (PRR-005) via _ledger_key_unlocked under the held hint lock."""
    with _HINT_LOCK:
        return _ledger_key_unlocked(vm_name, vm_id)


def register_capture(
    frame_hash: str,
    head_resolution: tuple[int, int] | None = None,
    content_rect: list[int] | tuple[int, int, int, int] | None = None,
    vm_name: str = "",
    vm_id: str = "",
    frame_size: tuple[int, int] | None = None,
    shaped: bool = False,
) -> None:
    """Register a capture for citation by the mouse tools and the commit
    guard (issue #125/#126). Production captures auto-register through this
    function at completion; callers that hold an out-of-band capture may
    register it explicitly. `head_resolution` is the display head AT CAPTURE
    (compared against the current head when the hash is cited); shaped=True
    marks a frame whose pixels were cropped/scaled after capture (it has no
    head-space mapping and refuses pointer citations). The record lands
    under the (vm_key, frame_hash) registry key, FIFO-capped at
    _REGISTRY_CAP entries."""
    rect: list[int] | None = None
    if content_rect is not None:
        rect = [int(v) for v in content_rect]
    size: tuple[int, int] | None = None
    if frame_size is not None:
        size = (int(frame_size[0]), int(frame_size[1]))
    head: tuple[int, int] | None = None
    if head_resolution is not None and head_resolution[0] and head_resolution[1]:
        head = (int(head_resolution[0]), int(head_resolution[1]))
    # PRR-005: the key resolves and the registry mutates under ONE
    # hint->ledger lock chain, and the sequence number draws inside it, so
    # registrations and input bumps keep a single total order and a
    # concurrent hint re-key cannot orphan this record under the pre-hint
    # name.
    with _HINT_LOCK:
        key = _ledger_key_unlocked(vm_name, vm_id)
        seq = next(_LEDGER_SEQ)
        with _LEDGER_LOCK:
            _CAPTURE_REGISTRY.pop((key, frame_hash), None)
            _CAPTURE_REGISTRY[(key, frame_hash)] = {
                "seq": seq,
                "vm_key": key,
                "head_resolution": head,
                "content_rect": rect,
                "frame_size": size,
                "shaped": bool(shaped),
            }
            while len(_CAPTURE_REGISTRY) > _REGISTRY_CAP:
                _CAPTURE_REGISTRY.pop(next(iter(_CAPTURE_REGISTRY)))


def record_console_input(vm_name: str = "", vm_id: str = "") -> None:
    """Record a console-input dispatch to that VM in the module's input
    ledger: the guard treats any capture registered at-or-before this stamp
    as stale. Bumped at DISPATCH inside the per-VM input lock by every input
    operation (timeouts included); a refused or never-dispatched input never
    bumps. The key resolves and the ledger mutates under the same atomic
    hint->ledger lock chain as register_capture (PRR-005)."""
    with _HINT_LOCK:
        key = _ledger_key_unlocked(vm_name, vm_id)
        if not key:
            return
        seq = next(_LEDGER_SEQ)
        mono = time.monotonic()
        with _LEDGER_LOCK:
            if seq > _LAST_INPUT_SEQ.get(key, 0):
                _LAST_INPUT_SEQ[key] = seq
            # issue #133: the idle clock bumps with the ledger seq, at every
            # input-dispatch point (heartbeat beats included).
            _LAST_INPUT_TS[key] = mono


def record_state_read(vm_name: str = "", vm_id: str = "") -> str:
    """Mint a UIA state-read receipt (issue #140): the receipt id returned
    here is what a guarded click cites as ``verified_state_receipt``. The
    sequence number draws from the shared _LEDGER_SEQ INSIDE the same atomic
    hint->ledger lock chain as register_capture (PRR-005), so a receipt's
    seq is comparable with the VM's input-dispatch stamps: later = observed
    after every input dispatched so far. A receipt attests ONLY that a
    successful state read happened at this point in the ledger order — it
    has no pixel domain and the guard's receipt channel takes no live-frame
    re-check. Unresolvable VM key answers "" (nothing citable), mirroring
    record_console_input's early return. Internal to the server: the
    supported entry point is a UIA read tool returning its ``state_receipt``;
    arbitrary direct minting has no live-state second leg, so no public tool
    exposes this function."""
    receipt_id = secrets.token_hex(16)
    with _HINT_LOCK:
        key = _ledger_key_unlocked(vm_name, vm_id)
        if not key:
            return ""
        seq = next(_LEDGER_SEQ)
        with _LEDGER_LOCK:
            _STATE_RECEIPT_REGISTRY.pop((key, receipt_id), None)
            _STATE_RECEIPT_REGISTRY[(key, receipt_id)] = {
                "seq": seq,
                "vm_key": key,
            }
            while len(_STATE_RECEIPT_REGISTRY) > _REGISTRY_CAP:
                _STATE_RECEIPT_REGISTRY.pop(next(iter(_STATE_RECEIPT_REGISTRY)))
    return receipt_id


def reset_input_ledger() -> None:
    """Clear the capture-citation registry, the state-receipt registry and
    the per-VM input ledger (test isolation). The sequence counter keeps
    running — only the ORDERING guarantees matter, and an empty ledger has
    nothing to order. Every per-VM citation registry the guard family owns
    MUST be cleared here (the #140 class: a new registry omitted from this
    reset leaks citations across tests — and across VMs — fail-OPENLY)."""
    # Issue #133: heartbeats are per-VM registry state too — stop every
    # timer BEFORE clearing (a leaked timer typing into a VM nobody owns is
    # the exact orphan the AC forbids), then clear the ledger maps.
    stop_all_heartbeats()
    with _LEDGER_LOCK:
        _CAPTURE_REGISTRY.clear()
        _LAST_INPUT_SEQ.clear()
        _STATE_RECEIPT_REGISTRY.clear()
        _LAST_INPUT_TS.clear()


def _lookup_capture(frame_hash: str, vm_key: str) -> dict | None:
    """The registry record for `frame_hash` when it belongs to `vm_key`,
    else None (unknown citation, or a hash registered for another VM — the
    registry keys on the (vm_key, frame_hash) TUPLE, PRR-006, so two VMs
    with pixel-identical frames keep independent records)."""
    if not frame_hash:
        return None
    with _LEDGER_LOCK:
        record = _CAPTURE_REGISTRY.get((vm_key, frame_hash))
        if record is None or record["vm_key"] != vm_key:
            return None
        return dict(record)


def _lookup_state_receipt(receipt_id: str, vm_key: str) -> dict | None:
    """The registry record for `receipt_id` when it belongs to `vm_key`,
    else None (never minted by this process, evicted, or minted for another
    VM — the (vm_key, receipt_id) TUPLE key keeps VMs independent, PRR-006).
    NO format gate: registry membership is the citation's security property
    (issue #140; the capture channel's 64-hex frame-hash format gate does not
    transfer — a malformed receipt id is simply an unknown citation and
    refuses through the structured commit_unverified family, as frozen by
    the #140 spec's never-minted sentinel)."""
    if not receipt_id:
        return None
    with _LEDGER_LOCK:
        record = _STATE_RECEIPT_REGISTRY.get((vm_key, receipt_id))
        if record is None or record["vm_key"] != vm_key:
            return None
        return dict(record)


def _last_input_seq_for(vm_key: str) -> int:
    with _LEDGER_LOCK:
        return _LAST_INPUT_SEQ.get(vm_key, 0)


def _input_seq_any_identity(vm_name: str, vm_id: str) -> int:
    """Issue #140: the MAX input-dispatch sequence across EVERY ledger key
    under which an input to this VM could have been recorded — the casefolded
    caller name, the explicit id, and the host-side hint-resolved GUID.

    Why this exists (plan-critic/reviewer-found false-fresh): a UIA read
    resolves its ref to a real GUID and mints the receipt under the GUID key,
    but a console input dispatched through an ALREADY-IN-FLIGHT cold ref (its
    ``ref.id`` set to the caller NAME before the read taught the hint) calls
    ``record_console_input`` with ``vm_id`` set to that echoed NAME — and
    ``_ledger_key_unlocked`` short-circuits on the truthy ``vm_id`` (an echoed
    NAME, not a GUID), recording the bump under the name key. A later
    by-name guarded click resolves through the now-known hint to the GUID key
    and would miss that name-keyed bump, allowing a stale citation. Taking the
    max across the identity's key spellings is FAIL-CLOSED (it can only ever
    add a stale refusal, never a new allow) and never over-stales across VMs
    because a name and its hint-GUID are the SAME VM. The frame-hash channel's
    equivalent window is the separately-disclosed #77 name-vs-GUID residual;
    the receipt channel is new here, so its freshness is domain-complete."""
    keys: set[str] = set()
    if vm_name and vm_name.strip():
        keys.add(vm_name.strip().casefold())
    if vm_id and vm_id.strip():
        keys.add(vm_id.strip().casefold())
    with _HINT_LOCK:
        if vm_name and vm_name.strip():
            hint = _NAME_GUID_HINTS.get(vm_name.strip().casefold())
            if hint:
                keys.add(hint)
    high = 0
    with _LEDGER_LOCK:
        for k in keys:
            seq = _LAST_INPUT_SEQ.get(k, 0)
            if seq > high:
                high = seq
    return high


def _bump_input(ref: vmident.VMRef) -> None:
    """The dispatch-time ledger bump shared by every input site (runs INSIDE
    the per-VM input lock, immediately before the leg that sends input)."""
    record_console_input(vm_name=ref.name, vm_id=ref.id)


def _register_captured_hash(
    frame_hash: str,
    head: tuple[int, int] | None,
    width: int,
    height: int,
    ref: vmident.VMRef,
    vmid: str = "",
) -> list[int] | None:
    """Auto-register a returned capture (the wait tools' hashes; runs INSIDE
    the held input lock so the registration orders against input dispatches).
    Returns the content_rect (None when the head is unknown) so the caller
    attaches the SAME rect it registered. `vmid` is the transport-reported
    GUID when one is available (empty keeps the ref-based keying, which
    canonicalizes through the hint map)."""
    rect = _content_rect(width, height, head)
    register_capture(
        frame_hash,
        head_resolution=head,
        content_rect=rect,
        vm_name=ref.name,
        vm_id=vmid,
        frame_size=(width, height),
        shaped=False,
    )
    return rect


def _be_head(be, guid: str) -> tuple[tuple[int, int] | None, dict]:
    """Tolerant be.head_resolution read for per-poll/per-frame head
    provenance: a backend without the method (older fakes) answers None —
    head absence is data (the content_rect key is then absent), never an
    error. WMIError/BackendUnavailable still propagate per the transport
    contract."""
    try:
        head, t = be.head_resolution(guid)
    except AttributeError:
        return None, {}
    if not head or not head[0] or not head[1]:
        return None, t
    return (int(head[0]), int(head[1])), t


def _audit_commit_guard(vm_name: str) -> None:
    """Record an ALLOWED guard decision through auditlog's configured sink
    (JSONL at cfg.audit_log_path; a stderr summary when unset). The agent id
    is left to auditlog's sentinel resolution (PRR-012: an explicit None
    overrode it and lost the authenticated-caller attribution the paired
    click row carries)."""
    auditlog.log_operation(
        tool="console_click_commit_guard",
        vm_name=vm_name,
        category="console_input",
        ok=True,
        duration_ms=0,
        error_class="",
    )


def _hint_for(vm_name: str) -> str | None:
    if not vm_name:
        return None
    with _HINT_LOCK:
        return _NAME_GUID_HINTS.get(vm_name.strip().casefold())


_IDENTITY_MARKER_PREFIX = "console input precondition: VM identity changed under name "


def _identity_guard(expected_guid: str, vm_name: str) -> str:
    """The fail-closed in-script identity check (issue #77): emitted right
    after the resolver binds $vmTarget and BEFORE any input. On a stale hint
    the child exits 1 with the marker on stderr before the op script's first
    action; the host refreshes the hint from the resolved GUID the marker
    carries (_check_input_rc)."""
    quoted_name = pswindows.ps_quote(vm_name)
    return (
        'if ("$vmTarget" -ne ' + pswindows.ps_quote(expected_guid) + ") {\n"
        "  [Console]::Error.WriteLine(" + pswindows.ps_quote(_IDENTITY_MARKER_PREFIX) +
        " + " + quoted_name + " + " +
        pswindows.ps_quote(": locked " + expected_guid + " but resolved ") + " + $vmTarget)\n"
        "  exit 1\n"
        "}\n"
    )


@contextmanager
def _input_lock(ref: vmident.VMRef) -> Iterator[None]:
    """Console input lock scope (issue #14): READ on the VM key so guest
    work proceeds during typing, plus WRITE on the second (vm, "console")
    key so two agents cannot interleave keystrokes. VM key is always
    outermost — no other site takes the console key, so no ordering cycle.

    Both keys are derived from ``ref.id``, which is the resolved GUID on the
    WMI transport, on the by-id PowerShell path, and — since issue #77 — on the
    by-name PowerShell path whenever the host-side hint map knows the name
    (the ref then carries the hinted GUID and the op script carries the
    in-script identity guard). With no hint the by-name path still keys on the
    caller-supplied NAME, where issue #18's fold resolves the VM inside the op
    script and the GUID is not known host-side before the spawn: the call
    stays name-keyed until a feeding read/sequence operation supplies a hint
    (raw input scripts neither emit nor parse VMID). Exclusion therefore spans
    name-vs-GUID addressing once a hint exists; the unhinted window is the
    disclosed residual, and the hinted-state guard keeps a stale hint from
    ever ACTING on the wrong identity.
    """
    with vmlocks.vm_lock(ref.id, mode="read"), vmlocks.vm_lock((ref.id, "console")):
        yield


def _console_lock_ref(vm_name: str, ref: vmident.VMRef) -> vmident.VMRef:
    """The ref whose id keys the console input lock for a READ (PRR-002):
    the GUID when the host-side hint map knows the caller's name — matching
    the lock key every hinted input op already uses, so a whole-wait read
    and a concurrent input exclude each other on the SAME identity — else
    the caller's ref unchanged (a by-id ref already carries the GUID; an
    unhinted by-name read stays name-keyed, the disclosed cold path). Only
    the LOCK key is hint-derived: the op script still resolves the VM by
    name inside the lock."""
    hint = _hint_for(vm_name)
    if hint:
        return vmident.VMRef(id=hint, name=ref.name)
    return ref


_PREFIX_LEN = 4

# Distinguishes the sibling temp files of two concurrent saves to the same
# path within one process; os.getpid() separates the processes.
_save_counter = itertools.count()

# Frame is the public return type of the image-producing operations, so it is
# nameable by downstream consumers rather than an underscore-private detail.
__all__ = ["ConsoleError", "Frame"]

# PS/2 scan-code set 1: (make, break) without the 0xE0 prefix. Keys in
# _EXTENDED_KEYS are emitted with 0xE0 before make and before break.
_KEY_SCANCODES: dict[str, tuple[int, int]] = {
    "enter": (0x1C, 0x9C),
    "escape": (0x01, 0x81),
    "esc": (0x01, 0x81),
    "tab": (0x0F, 0x8F),
    "backspace": (0x0E, 0x8E),
    "space": (0x39, 0xB9),
    "capslock": (0x3A, 0xBA),
    "delete": (0x53, 0xD3),
    "insert": (0x52, 0xD2),
    "home": (0x47, 0xC7),
    "end": (0x4F, 0xCF),
    "pageup": (0x49, 0xC9),
    "pagedown": (0x51, 0xD1),
    "up": (0x48, 0xC8),
    "down": (0x50, 0xD0),
    "left": (0x4B, 0xCB),
    "right": (0x4D, 0xCD),
    "f1": (0x3B, 0xBB),
    "f2": (0x3C, 0xBC),
    "f3": (0x3D, 0xBD),
    "f4": (0x3E, 0xBE),
    "f5": (0x3F, 0xBF),
    "f6": (0x40, 0xC0),
    "f7": (0x41, 0xC1),
    "f8": (0x42, 0xC2),
    "f9": (0x43, 0xC3),
    "f10": (0x44, 0xC4),
    "f11": (0x57, 0xD7),
    "f12": (0x58, 0xD8),
    "leftshift": (0x2A, 0xAA),
    "rightshift": (0x36, 0xB6),
    "leftctrl": (0x1D, 0x9D),
    "rightctrl": (0x1D, 0x9D),
    "leftalt": (0x38, 0xB8),
    "rightalt": (0x38, 0xB8),
    # letters (set 1 make codes; break = make | 0x80)
    "q": (0x10, 0x90), "w": (0x11, 0x91), "e": (0x12, 0x92), "r": (0x13, 0x93),
    "t": (0x14, 0x94), "y": (0x15, 0x95), "u": (0x16, 0x96), "i": (0x17, 0x97),
    "o": (0x18, 0x98), "p": (0x19, 0x99),
    "a": (0x1E, 0x9E), "s": (0x1F, 0x9F), "d": (0x20, 0xA0), "f": (0x21, 0xA1),
    "g": (0x22, 0xA2), "h": (0x23, 0xA3), "j": (0x24, 0xA4), "k": (0x25, 0xA5),
    "l": (0x26, 0xA6),
    "z": (0x2C, 0xAC), "x": (0x2D, 0xAD), "c": (0x2E, 0xAE), "v": (0x2F, 0xAF),
    "b": (0x30, 0xB0), "n": (0x31, 0xB1), "m": (0x32, 0xB2),
    # digits row
    "1": (0x02, 0x82), "2": (0x03, 0x83), "3": (0x04, 0x84), "4": (0x05, 0x85),
    "5": (0x06, 0x86), "6": (0x07, 0x87), "7": (0x08, 0x88), "8": (0x09, 0x89),
    "9": (0x0A, 0x8A), "0": (0x0B, 0x8B),
    # punctuation (set 1 make codes; break = make | 0x80)
    "minus": (0x0C, 0x8C), "equals": (0x0D, 0x8D),
    "leftbracket": (0x1A, 0x9A), "rightbracket": (0x1B, 0x9B),
    "semicolon": (0x27, 0xA7), "apostrophe": (0x28, 0xA8), "grave": (0x29, 0xA9),
    "backslash": (0x2B, 0xAB),
    "comma": (0x33, 0xB3), "period": (0x34, 0xB4), "slash": (0x35, 0xB5),
    # numeric keypad: unprefixed except numdivide/numenter, which the
    # controller emits with the 0xE0 prefix (see _EXTENDED_KEYS)
    "num0": (0x52, 0xD2), "num1": (0x4F, 0xCF), "num2": (0x50, 0xD0),
    "num3": (0x51, 0xD1), "num4": (0x4B, 0xCB), "num5": (0x4C, 0xCC),
    "num6": (0x4D, 0xCD), "num7": (0x47, 0xC7), "num8": (0x48, 0xC8),
    "num9": (0x49, 0xC9), "numdecimal": (0x53, 0xD3),
    "nummultiply": (0x37, 0xB7), "numsubtract": (0x4A, 0xCA),
    "numadd": (0x4E, 0xCE), "numlock": (0x45, 0xC5),
    "numdivide": (0x35, 0xB5), "numenter": (0x1C, 0x9C),
    # Windows (GUI) and Application keys: extended, E0 before make and break
    "leftwin": (0x5B, 0xDB), "rightwin": (0x5C, 0xDC), "apps": (0x5D, 0xDD),
}
# Extended (0xE0-prefixed) keys per the PS/2 set-1 controller stream.
# rightctrl/rightalt share the left-side make/break bytes but the controller
# requires the 0xE0 prefix to distinguish them from left-ctrl/left-alt.
# Membership is keyed by the CALLED name: the aliases win/menu are listed
# here so they encode with the same E0 prefix as leftwin/apps (issue #25).
_EXTENDED_KEYS = {"up", "down", "left", "right", "delete", "insert",
                  "home", "end", "pageup", "pagedown", "rightctrl", "rightalt",
                  "leftwin", "rightwin", "apps", "win", "menu",
                  "numdivide", "numenter"}
# Aliases that map onto other entries.
_KEY_SCANCODES["ctrl"] = _KEY_SCANCODES["leftctrl"]
_KEY_SCANCODES["alt"] = _KEY_SCANCODES["leftalt"]
_KEY_SCANCODES["shift"] = _KEY_SCANCODES["leftshift"]
_KEY_SCANCODES["win"] = _KEY_SCANCODES["leftwin"]
_KEY_SCANCODES["menu"] = _KEY_SCANCODES["apps"]
# Single-character punctuation aliases (populated by the loop below; kept as
# a set so the recovery message can list them as a separate space-separated
# clause instead of interleaving them into the comma-separated name list).
_PUNCT_ALIASES: set[str] = set()
for _punct_alias, _punct_name in (
        ("-", "minus"), ("=", "equals"), ("[", "leftbracket"),
        ("]", "rightbracket"), ("\\", "backslash"), (";", "semicolon"),
        ("'", "apostrophe"), ("`", "grave"), (",", "comma"), (".", "period"),
        ("/", "slash")):
    _KEY_SCANCODES[_punct_alias] = _KEY_SCANCODES[_punct_name]
    _PUNCT_ALIASES.add(_punct_alias)
del _punct_alias, _punct_name


class ConsoleError(RuntimeError):
    """Structured console-operation failure."""


# ---------------------------------------------------------------------------
# script fragments (all single-purpose, parse-tested)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# folded single-process script construction (issue #18)
#
# Every console call used to resolve the VM GUID, then the display head, then
# the device, each in its own powershell.exe (2-6 cold PowerShell 5.1 starts
# per call). Each op now builds ONE script: a prelude binds $vmTarget (the PR
# #4 resolver embedded by name, or the validated GUID preamble by id), one
# in-process WMI lookup fetches $vm, and the operation runs — chunked input
# and the screenshot fallback chain loop inside the script.
# ---------------------------------------------------------------------------

def _vm_prelude(
    cfg: Config, vm_name: str, vm_id: str, timing: _PsTiming, guarded: bool = False,
) -> tuple[str, vmident.VMRef]:
    """(prelude, ref): the script lines binding $vmTarget, plus the ref the
    caller needs (the console-input lock key and the result's display name).

    By id: vmident.resolve runs first (one spawn) so policy.vm_allowed sees the
    GUID's resolved name BEFORE any guest mutation (issue #8's contract), then
    the preamble binds the validated GUID directly. By name: the caller-name
    validation and policy.vm_allowed run host-side with no spawn (a denied name
    still starts nothing), the PR #4 resolver is embedded unchanged, and the
    GUID arrives on stdout when the process runs. With a host-side hint
    (issue #77) the ref carries the hinted GUID — the lock keys on the
    canonical identity — and `guarded=True` embeds the in-script identity
    guard that fails closed on a stale hint before any input; with no hint the
    ref carries the caller-supplied name as its lock key (the disclosed cold
    path)."""
    if vm_id:
        ref = _resolve_ps(cfg, vm_name, vm_id, timing)
        return guestexec.vm_target_preamble(ref.id), ref
    vmident.checked_caller_name(vm_name)
    policy.vm_allowed(cfg, vm_name)
    hint = _hint_for(vm_name) if guarded else None
    if hint is not None:
        return (
            vmident.resolver_prelude(vm_name) + _identity_guard(hint, vm_name),
            vmident.VMRef(id=hint, name=vm_name),
        )
    return vmident.resolver_prelude(vm_name), vmident.VMRef(id=vm_name, name=vm_name)


_VM_LOOKUP = (
    "$vm = Get-CimInstance -Namespace '" + _WMI_NS + "' -ClassName Msvm_ComputerSystem "
    "-Filter \"Name='$vmTarget'\"\n"
    "if (-not $vm) { throw 'VM not found in WMI namespace (is it running?)' }\n"
)

_KEYBOARD_LOOKUP = (
    "$kb = Get-CimAssociatedInstance -InputObject $vm -ResultClassName Msvm_Keyboard "
    "| Select-Object -First 1\n"
    "if (-not $kb) { throw 'no keyboard device associated with the VM' }\n"
)

# The OBSERVING variant (get_display_info): absence is data, not an error — the
# base script and the WMI transport both report keyboard_present=false, and a
# stopped VM (which is exactly what this tool inspects) carries no keyboard
# association, so the throwing input-op guard must not be folded in here.
_KEYBOARD_LOOKUP_SOFT = (
    "$kb = Get-CimAssociatedInstance -InputObject $vm -ResultClassName Msvm_Keyboard "
    "| Select-Object -First 1\n"
)

# The synthetic mouse is selected with a SystemName key filter (FND-16): the
# per-device association scan this replaces was O(#mice on host) WMI calls.
_MOUSE_SYNTHETIC = (
    "$m = Get-CimInstance -Namespace '" + _WMI_NS + "' -ClassName Msvm_SyntheticMouse "
    "-Filter \"SystemName='$vmTarget'\" -EA Stop\n"
)

# PS/2 fallback (AC14): Msvm_Ps2Mouse supports SetButtonState, SetScrollPosition
# and ClickButton but NOT SetAbsolutePosition, so it serves non-positional ops
# only — positional ops raise the structured error instead of acting.
_MOUSE_PS2 = (
    "$m = Get-CimInstance -Namespace '" + _WMI_NS + "' -ClassName Msvm_Ps2Mouse "
    "-Filter \"SystemName='$vmTarget'\" -EA Stop\n"
)


def _mouse_selection_lines() -> list[str]:
    """Select the non-positional mouse BEFORE dispatch from the documented
    Msvm_SyntheticMouse.EnabledState contract (2 = guest supports synthetic,
    3 = guest does not support it). Presence alone is not usability: a blank
    Gen1 VM exposes the synthetic object with EnabledState=3 and fails its
    methods with ReturnValue=32768. Never replay an operation through PS/2
    after a synthetic failure because a failed method does not prove that no
    input was delivered. ``$m`` is left holding the selected device."""
    return [
        "$mouseDevice = 'synthetic'",
        "$mouseFallbackReason = ''",
        "if (-not $m) {",
        _MOUSE_PS2,
        "    if (-not $m) { throw 'no mouse device associated with the VM' }",
        "    $mouseDevice = 'ps2'",
        "    $mouseFallbackReason = 'synthetic_absent'",
        "} elseif ($m.$mouseStateProp -eq 2) {",
        "    # guest supports the synthetic mouse; keep it",
        "} elseif ($m.$mouseStateProp -eq 3) {",
        _MOUSE_PS2,
        "    if (-not $m) { throw 'no usable mouse device associated with the VM: the synthetic mouse is disabled for this guest and no PS/2 mouse was found' }",
        "    $mouseDevice = 'ps2'",
        "    $mouseFallbackReason = 'synthetic_disabled'",
        "} else {",
        "    throw ('unexpected Msvm_SyntheticMouse ' + $mouseStateProp + '=' + $m.$mouseStateProp + "
        "'; refusing mouse dispatch (expected 2=supported or 3=unsupported)')",
        "}",
    ]


def _sequence_mouse_selection_lines() -> list[str]:
    """Compact equivalent of ``_mouse_selection_lines`` for the folded
    sequence script, whose 32766-char command-line budget is a frozen gate.
    ``$msp`` is set by the caller before this runs; ``$ms`` preserves the
    synthetic device's state across the PS/2 query overwriting ``$m``."""
    return [
        "$md = 'synthetic'",
        "$mfr = ''",
        "$ms = if ($m) { $m.$msp } else { -1 }",
        "if ($m -and ($ms -eq 2)) {",
        "} else {",
        "    if ($m -and ($ms -ne 3)) { throw ('unexpected Msvm_SyntheticMouse ' + $msp + '=' + $m.$msp) }",
        _MOUSE_PS2.rstrip("\n"),
        "    if (-not $m) { if ($ms -eq 3) { throw 'no usable mouse device associated with the VM' } else { throw 'no mouse device associated with the VM' } }",
        "    $md = 'ps2'",
        "    $mfr = if ($ms -eq 3) { 'synthetic_disabled' } else { 'synthetic_absent' }",
        "}",
    ]

_HEAD_LOOKUP = (
    "$vh = Get-CimAssociatedInstance -InputObject $vm -ResultClassName Msvm_VideoHead "
    "| Select-Object -First 1\n"
)

# ---------------------------------------------------------------------------
# command-line size budgets (issue #81)
#
# CreateProcess caps the SPAWNABLE command line at _CMDLINE_CHAR_LIMIT (32766)
# characters — the raw 32767 buffer includes the terminating null (PRR-103,
# below) — and a folded script costs ~386 fixed argv characters (the
# powershell.exe path, the three flags and "-EncodedCommand ") plus 8/3 argv
# characters per script character
# (UTF-16LE bytes, base64-encoded at 4/3) — measured with real subprocess.Popen
# (trace 75-76-78-81-83-84-collated, 02-reproduction.md). Two growth terms rode
# that cliff: the scancode seed (~4 script chars per code, cliff at ~2465 codes
# for the vm1abc prelude) and the unrolled sequence-step codes array. The
# budgets below keep every composed line WELL under the limit, not at its edge,
# so a longer VM-name prelude cannot tip a leg over.
# ---------------------------------------------------------------------------

#: scancode codes carried by ONE folded type_scancodes process; ordinary inputs
#: (<= this many codes) keep the exact single-process seed D-02 AC19 pins, and
#: oversized arrays split into consecutive processes each carrying a contiguous
#: slice as its own seed (all delivered in order, one input lock spanning them).
_SCANCODES_PER_SCRIPT = 1600

#: script-character budget for ONE composed command; a script longer than this
#: is over-engineered against the 32767 cliff (~24k argv at this size) and, for
#: sequence steps, triggers the compact in-script codes encoding.
_SCRIPT_CHAR_BUDGET = 9000

#: the CreateProcess command-line ceiling itself (issue #81 measurement).
#: PRR-103: CreateProcess's 32767 ceiling INCLUDES the terminating null, so
#: an exactly-32767-character line cannot spawn (executed probe: 32766
#: spawns, 32767 -> WinError 206) — the budget is the largest SPAWNABLE
#: line. A composed argv longer than this fails to spawn at all, so a plan
#: that cannot be brought under it is refused pre-spawn rather than launched
#: into the cliff.
_CMDLINE_CHAR_LIMIT = 32766

# Per-process identity emission (issues #82/#83): every folded script that
# drives console input or polling reports the GUID its own resolver bound, so
# the host can validate the by-name identity it acted on and feed the hint map.
# $vmTarget IS the validated GUID on both addressing paths — the exact seam
# shape _folded_capture_script established.
_VMID_EMIT_LINE = "Write-Output ('VMID=' + $vmTarget)"

# In-script replication of _scale_to_head (issue #18): the head resolution is
# only known inside the script, so the frame->head scaling runs there. Python
# round() and [math]::Round both round half to even, and the grouping below is
# the same expression order, so the results are bit-identical to the Python
# reference (AC16 keeps _scale_to_head as that reference).
#
# Issue #125: %BANDINIT seeds the letterbox band bounds ($bandl/$bandt/
# $bandr/$bandb) when the caller cited a capture whose content_rect threads
# into the mapping; empty means no rect and the band branch is dead ($bandl
# stays $null). The band branch mirrors the Python reference's rect-relative
# arithmetic exactly: points INSIDE the frame but OUTSIDE the rect are
# refused (they are letterbox bands and have no head-space meaning), while
# out-of-frame points still clamp (the anchor's semantics).
#
# PRR-027: %CITEDHEAD seeds the in-script compare of the live head against
# the CITED capture's recorded head; empty means the record carries no head
# and there is nothing to compare.
_SCALE_TO_HEAD = (
    "$x = %X\n"
    "$y = %Y\n"
    "$fw = %FW\n"
    "$fh = %FH\n"
    "$hw = $vh.CurrentHorizontalResolution\n"
    "$hh = $vh.CurrentVerticalResolution\n"
    "%CITEDHEAD"
    "%BANDINIT"
    "if ($null -ne $bandl) {\n"
    "    if ((($x -ge 0) -and ($y -ge 0) -and (($fw -eq 0) -or ($x -lt $fw)) "
    "-and (($fh -eq 0) -or ($y -lt $fh))) -and ((($x -lt $bandl) -or "
    "($x -ge $bandr) -or ($y -lt $bandt) -or ($y -ge $bandb)))) { throw "
    "'letterbox band point refused: frame coordinates inside the letterbox "
    "bands have no head-space meaning' }\n"
    "    $hx = [math]::Round(($x - $bandl) * $hw / ($bandr - $bandl))\n"
    "    $hy = [math]::Round(($y - $bandt) * $hh / ($bandb - $bandt))\n"
    "} elseif ($fw -or $fh) {\n"
    "    $hx = [math]::Round($x * $hw / $fw)\n"
    "    $hy = [math]::Round($y * $hh / $fh)\n"
    "} else {\n"
    "    $hx = $x\n"
    "    $hy = $y\n"
    "}\n"
    "$hx = [math]::Max(0, [math]::Min($hx, $hw - 1))\n"
    "$hy = [math]::Max(0, [math]::Min($hy, $hh - 1))\n"
)

_BAND_REFUSAL_MESSAGE = (
    "letterbox band point refused: frame coordinates inside the letterbox "
    "bands have no head-space meaning"
)


def _band_init_lines(
    content_rect: list[int] | tuple[int, int, int, int] | None,
) -> str:
    """The %BANDINIT replacement: the four band-bound literals, or '' when no
    rect is cited (the branch then never fires and the script's scaling block
    behaves exactly as the pre-#125 one)."""
    if content_rect is None:
        return ""
    left, top, right, bottom = (int(v) for v in content_rect)
    return (
        f"$bandl = {left}\n"
        f"$bandt = {top}\n"
        f"$bandr = {right}\n"
        f"$bandb = {bottom}\n"
    )


def _cited_head_lines(head: tuple[int, int] | None) -> str:
    """The %CITEDHEAD replacement (PRR-027): an in-script compare of the
    live head against the CITED capture's recorded head, thrown BEFORE
    SetAbsolutePosition — the single-process closer for the gap between the
    host-side head preflight and this script's own head read (a resolution
    change between them would map the cited rect onto the wrong head). ''
    when the cited record carries no head (nothing to compare)."""
    if head is None:
        return ""
    w, h = int(head[0]), int(head[1])
    return (
        f"if (($hw -ne {w}) -or ($hh -ne {h})) {{ throw "
        f"'stale frame: the cited capture was taken at head {w}x{h} "
        f"but the current head is ' + $hw + ' x ' + $hh }}\n"
    )


def _folded_mouse_positional_script(
    prelude: str, x: int, y: int, frame_w: int, frame_h: int,
    click: bool, button: int,
    content_rect: list[int] | tuple[int, int, int, int] | None = None,
    cited_head: tuple[int, int] | None = None,
) -> str:
    """One positional mouse op (mouse_move, click with coordinates) in one
    process. The synthetic mouse is REQUIRED — absolute positioning has no PS/2
    equivalent, so its absence raises the structured error instead of acting.
    The head is looked up in-script and its absence throws rather than clicking
    blind, and _scale_to_head's arithmetic runs here with the same grouping as
    the Python reference — including the rect-relative branch when a cited
    capture's content_rect is threaded in (issue #125) and the cited-head
    compare when the record carries one (PRR-027)."""
    parts = [
        prelude,
        _VM_LOOKUP,
        _MOUSE_SYNTHETIC,
        "$mouseStateProp = 'Enabled' + 'State'\n",
        "if (-not $m) { throw 'no synthetic mouse device associated with the VM' }",
        "if ($m.$mouseStateProp -ne 2) { throw 'no synthetic mouse device usable by this guest' }",
        _VMID_EMIT_LINE,
        _HEAD_LOOKUP,
        # The guard rejects a head that reports no resolution as well as a head
        # that is absent: wmiconsole.head_resolution, _scale_to_head and
        # _parse_head all treat a zero-resolution head as unavailable, and the
        # in-script clamp would otherwise collapse a 0/null resolution to (0,0)
        # and position at the origin instead of erroring.
        "if ((-not $vh) -or (-not $vh.CurrentHorizontalResolution) "
        "-or (-not $vh.CurrentVerticalResolution)) { throw 'display head "
        "resolution unavailable: pass frame_width/frame_height equal to the "
        "display resolution to skip scaling' }",
        _SCALE_TO_HEAD
        .replace("%X", str(x)).replace("%Y", str(y))
        .replace("%FW", str(frame_w)).replace("%FH", str(frame_h))
        .replace("%CITEDHEAD", _cited_head_lines(cited_head))
        .replace("%BANDINIT", _band_init_lines(content_rect)),
        "$r0 = Invoke-CimMethod -InputObject $m -MethodName SetAbsolutePosition "
        "-ErrorAction Stop -Arguments @{ HorizontalPosition = $hx; VerticalPosition = $hy }",
        "if ($r0.ReturnValue -ne 0) { throw ('SetAbsolutePosition failed with "
        "ReturnValue=' + $r0.ReturnValue) }",
    ]
    if click:
        parts += [
            "$r = Invoke-CimMethod -InputObject $m -MethodName ClickButton "
            "-ErrorAction Stop -Arguments @{ ButtonIndex = " + str(button) + " }",
            "if ($r.ReturnValue -ne 0) { throw ('ClickButton failed with "
            "ReturnValue=' + $r.ReturnValue) }",
            "Write-Output ('RC=' + $r.ReturnValue)",
        ]
    parts += [
        "Write-Output ('HEADX=' + $hx)",
        "Write-Output ('HEADY=' + $hy)",
    ]
    return "\n".join(parts)


def _require_int(meta: dict[str, str], key: str, ctx: str) -> int:
    raw = meta.get(key, "")
    try:
        return int(raw)
    except (TypeError, ValueError):
        raise ConsoleError(f"console {ctx}: missing {key} in the folded result") from None


def _folded_screenshot_script(prelude: str, width: int, height: int) -> str:
    """One script for the whole capture: the de-duplicated size chain
    (requested -> head native if different -> 640x480 -> 320x240) is built and
    looped in-process, never attempting a size twice; metadata rides stdout
    ahead of the payload JSON."""
    return "\n".join([
        prelude,
        _VM_LOOKUP,
        "$svc = Get-CimInstance -Namespace '" + _WMI_NS + "' "
        "-ClassName Msvm_VirtualSystemManagementService\n",
        _HEAD_LOOKUP,
        "if ($vh) { Write-Output ('HEAD=' + $vh.CurrentHorizontalResolution + 'x' "
        "+ $vh.CurrentVerticalResolution) }\n",
        "Write-Output ('VMID=' + $vmTarget)\n",
        "$sizes = @(,(" + str(width) + "," + str(height) + "))\n",
        "if ($vh) {\n",
        "    $hh = $vh.CurrentHorizontalResolution\n",
        "    $vv = $vh.CurrentVerticalResolution\n",
        "    $dup = $false\n",
        "    foreach ($s in $sizes) { if ($s[0] -eq $hh -and $s[1] -eq $vv) { $dup = $true } }\n",
        "    if (-not $dup) { $sizes += ,($hh,$vv) }\n",
        "}\n",
        "$sizes += ,(640,480)\n",
        "$sizes += ,(320,240)\n",
        "$seen = @{}\n",
        "$attempted = @()\n",
        "$used = $null\n",
        "$payload = $null\n",
        "$lastError = ''\n",
        "foreach ($s in $sizes) {\n",
        "    $key = '' + $s[0] + 'x' + $s[1]\n",
        "    if ($seen.ContainsKey($key)) { continue }\n",
        "    $seen[$key] = $true\n",
        "    $attempted += $key\n",
        "    try {\n",
        "        $r = Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage "
        "-ErrorAction Stop -Arguments @{\n",
        "            TargetSystem = $vm\n",
        "            WidthPixels  = $s[0]\n",
        "            HeightPixels = $s[1]\n",
        "        }\n",
        "        if ($r.ReturnValue -ne 0) { throw ('GetVirtualSystemThumbnailImage failed "
        "with ReturnValue=' + $r.ReturnValue) }\n",
        "        $payload = $r.ImageData\n",
        # A ReturnValue-0 capture with a WRONG-LENGTH payload is corrupt, not
        # a success: without this in-script guard the chain would commit the
        # size (issue #81) and surface as a host-side length error instead of
        # advancing to the next chain size. Same shape as the poll scripts'
        # guard (the length invariant: 4-byte prefix + W*H*2 RGB565).
        "        $pxLen = 0; if ($payload -ne $null) { $pxLen = $payload.Length }\n",
        "        $pxWant = 4 + ($s[0] * $s[1] * 2)\n",
        "        if ($pxLen -ne $pxWant) { throw ('thumbnail payload length mismatch: "
        "got ' + $pxLen + ' bytes, expected ' + $pxWant) }\n",
        "        $used = $key\n",
        "        break\n",
        "    } catch {\n",
        "        $lastError = $_.Exception.Message\n",
        "    }\n",
        "}\n",
        "if ($used -eq $null) {\n",
        "    Write-Output ('ATTEMPTED=' + ($attempted -join ','))\n",
        "    throw $lastError\n",
        "}\n",
        "Write-Output ('SIZES=' + ($attempted -join ','))\n",
        "Write-Output ('USED=' + $used)\n",
        "[PSCustomObject]@{\n",
        "    returnValue = 0\n",
        "    imageDataB64 = [Convert]::ToBase64String($payload)\n",
        "} | ConvertTo-Json -Compress\n",
    ])


def _folded_capture_script(prelude: str, width: int, height: int) -> str:
    """One self-contained capture at a single size (capture_sequence's per-frame
    script: each frame resolves the VM itself, so no separate GUID process).
    Issue #125: also reads the head and emits HEAD= so each frame carries the
    head resolution it was captured against (content_rect provenance)."""
    return "\n".join([
        prelude,
        _VM_LOOKUP,
        "$vh = $null\n",
        "try { $vh = Get-CimAssociatedInstance -InputObject $vm "
        "-ResultClassName Msvm_VideoHead | Select-Object -First 1 } catch { }\n",
        "if ($vh) { Write-Output ('HEAD=' + $vh.CurrentHorizontalResolution "
        "+ 'x' + $vh.CurrentVerticalResolution) }\n",
        "$svc = Get-CimInstance -Namespace '" + _WMI_NS + "' "
        "-ClassName Msvm_VirtualSystemManagementService\n",
        "$r = Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage "
        "-ErrorAction Stop -Arguments @{\n",
        "    TargetSystem = $vm\n",
        "    WidthPixels  = " + str(width) + "\n",
        "    HeightPixels = " + str(height) + "\n",
        "}\n",
        "if ($r.ReturnValue -ne 0) { throw ('GetVirtualSystemThumbnailImage failed "
        "with ReturnValue=' + $r.ReturnValue) }\n",
        # Per-frame identity emission (issue #82): each folded process resolves
        # the VM by name, so the frame reports the GUID it actually captured
        # and the host can refuse a sequence that spans two identities.
        # $vmTarget IS the validated GUID on both addressing paths (the PR #4
        # resolver binds it by name, the preamble binds it by id) —
        # Msvm_ComputerSystem has no Id property (Name carries the GUID), so
        # the emission must read $vmTarget like the screenshot script does.
        "Write-Output ('VMID=' + $vmTarget)\n",
        "[PSCustomObject]@{\n",
        "    returnValue = $r.ReturnValue\n",
        "    imageDataB64 = [Convert]::ToBase64String($r.ImageData)\n",
        "} | ConvertTo-Json -Compress\n",
    ])


# Poll loop: bounded by max_polls. When the baseline is empty the FIRST polled
# frame becomes the baseline (first-poll-is-baseline semantics); change is
# reported only when a later poll's hash differs from that baseline. HASH is
# always the full lowercase-hex sha256 of the PIXEL payload (the ImageData bytes
# after the 4-byte opaque prefix) — byte-identical to the host-side _frame_hash,
# so a returned frame_hash round-trips as a baseline_hash for cross-call change
# detection.
def _folded_wait_frame_script(
    prelude: str, baseline_hash: str, width: int, height: int,
    timeout_s: int, interval_s: int,
) -> str:
    max_polls = math.ceil(timeout_s / interval_s)
    return "\n".join([
        prelude,
        _VM_LOOKUP,
        "$svc = Get-CimInstance -Namespace '" + _WMI_NS + "' "
        "-ClassName Msvm_VirtualSystemManagementService\n",
        _VMID_EMIT_LINE + "\n",
        "$deadline = (Get-Date).AddSeconds(" + str(int(timeout_s)) + ")\n",
        "$polls = 0\n",
        "$baseline = '" + baseline_hash + "'\n",
        "$lastHash = ''\n",
        "$sha = New-Object Security.Cryptography.SHA256Managed\n",
        "while ($polls -lt " + str(max_polls) + ") {\n",
        "    if ((Get-Date) -ge $deadline) { Write-Output ('STOP=deadline POLLS=' + $polls + ' HASH=' + $lastHash); break }\n",
        "    $r = Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage -ErrorAction Stop -Arguments @{\n",
        "        TargetSystem = $vm\n",
        "        WidthPixels  = " + str(width) + "\n",
        "        HeightPixels = " + str(height) + "\n",
        "    }\n",
        "    if ($r.ReturnValue -ne 0) { throw ('GetVirtualSystemThumbnailImage failed with ReturnValue=' + $r.ReturnValue) }\n",
        "    $polls++\n",
        # Per-poll head provenance (issue #125): each poll re-reads the head
        # and emits HEAD= ahead of its hash, so a returned frame_hash's
        # head_resolution/content_rect come from THE POLL THAT PRODUCED IT.
        # The try/catch tolerates a head that cannot be read (a VM mid-teardown
        # still answers captures) — absence is data, same as _HEAD_LOOKUP.
        "    $vh = $null\n",
        "    try { $vh = Get-CimAssociatedInstance -InputObject $vm -ResultClassName Msvm_VideoHead | Select-Object -First 1 } catch { }\n",
        "    if ($vh) { Write-Output ('HEAD=' + $vh.CurrentHorizontalResolution + 'x' + $vh.CurrentVerticalResolution) }\n",
        # A short buffer makes the count negative, and ComputeHash's method
        # error is NON-terminating: without this guard the exception is
        # swallowed, $hash keeps its stale value, the loop polls to the
        # deadline and the caller is told {ok: true, changed: false}. The
        # in-process WMI leg checks the payload against the dimensions it
        # asked for; this leg does the same, so a truncated payload is a
        # structured error on both transports rather than a silently wrong
        # digest.
        "    $pxLen = 0; if ($r.ImageData -ne $null) { $pxLen = $r.ImageData.Length }\n",
        "    $pxWant = 4 + (" + str(width) + " * " + str(height) + " * 2)\n",
        "    if ($pxLen -ne $pxWant) { throw ('thumbnail payload length mismatch: got ' + $pxLen + ' bytes, expected ' + $pxWant) }\n",
        "    $hash = ([System.BitConverter]::ToString($sha.ComputeHash($r.ImageData, 4, $r.ImageData.Length - 4)) -replace '-','').ToLowerInvariant()\n",
        "    $lastHash = $hash\n",
        "    if ($baseline -eq '') { $baseline = $hash }\n",
        "    if ($hash -ne $baseline) {\n",
        "        Write-Output ('STOP=changed POLLS=' + $polls + ' HASH=' + $hash)\n",
        "        Write-Output ('FRAME=' + [Convert]::ToBase64String($r.ImageData))\n",
        "        break\n",
        "    }\n",
        "    if ($polls -ge " + str(max_polls) + " -or (Get-Date) -ge $deadline) { Write-Output ('STOP=deadline POLLS=' + $polls + ' HASH=' + $hash); break }\n",
        "    Start-Sleep -Milliseconds " + str(interval_s * 1000) + "\n",
        "}\n",
    ])


# Settle loop: bounded by max_polls (derived from timeout_s*1000/interval_ms).
# A quiet window of stable_ms must elapse after the most recent CHANGE before
# the loop reports STOP=stable with that settled frame. Without a supplied
# baseline the FIRST polled frame starts the window (first-poll-is-baseline,
# same as the change wait); with a baseline the window starts only at the
# first frame that DIFFERS from it, so "my input did nothing" (STOP=unchanged)
# is distinguishable from "already settled" (STOP=stable). HASH is the full
# lowercase-hex sha256 of the PIXEL payload (bytes after the 4-byte opaque
# prefix) — byte-identical to the host-side _frame_hash, so a returned
# frame_hash round-trips as a baseline_hash. A quiet window longer than
# (max_polls - 1) * interval_ms cannot be observed within the poll cap and
# honestly reports STOP=deadline.
def _folded_wait_stable_script(
    prelude: str, baseline_hash: str, stable_ms: int, width: int, height: int,
    timeout_s: int, interval_ms: int,
) -> str:
    max_polls = math.ceil(timeout_s * 1000 / interval_ms)
    return "\n".join([
        prelude,
        _VM_LOOKUP,
        "$svc = Get-CimInstance -Namespace '" + _WMI_NS + "' "
        "-ClassName Msvm_VirtualSystemManagementService\n",
        _VMID_EMIT_LINE + "\n",
        "$deadline = (Get-Date).AddSeconds(" + str(int(timeout_s)) + ")\n",
        "$polls = 0\n",
        "$baseline = '" + baseline_hash + "'\n",
        # The reference STARTS at the supplied baseline (empty when none): a
        # frame that still matches the baseline must NOT start the quiet
        # window — only the first frame that DIFFERS from it does (the WMI
        # leg performs the identical init through ref_hash = baseline or None).
        "$refHash = '" + baseline_hash + "'\n",
        "$lastHash = ''\n",
        "$lastChange = $null\n",
        "$moveSeen = $false\n",
        "$sha = New-Object Security.Cryptography.SHA256Managed\n",
        "while ($polls -lt " + str(max_polls) + ") {\n",
        "    if ((Get-Date) -ge $deadline) {\n",
        "        if (($baseline -ne '') -and ($polls -gt 0) -and (-not $moveSeen)) { Write-Output ('STOP=unchanged POLLS=' + $polls + ' HASH=' + $lastHash) }\n",
        "        else { Write-Output ('STOP=deadline POLLS=' + $polls + ' HASH=' + $lastHash) }\n",
        "        break\n",
        "    }\n",
        "    $r = Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage -ErrorAction Stop -Arguments @{\n",
        "        TargetSystem = $vm\n",
        "        WidthPixels  = " + str(width) + "\n",
        "        HeightPixels = " + str(height) + "\n",
        "    }\n",
        "    if ($r.ReturnValue -ne 0) { throw ('GetVirtualSystemThumbnailImage failed with ReturnValue=' + $r.ReturnValue) }\n",
        "    $polls++\n",
        # Per-poll head provenance (issue #125), same shape as the change wait:
        # the LAST HEAD= line before the terminal STOP= is the producing
        # poll's head (meta folds repeated keys last-wins).
        "    $vh = $null\n",
        "    try { $vh = Get-CimAssociatedInstance -InputObject $vm -ResultClassName Msvm_VideoHead | Select-Object -First 1 } catch { }\n",
        "    if ($vh) { Write-Output ('HEAD=' + $vh.CurrentHorizontalResolution + 'x' + $vh.CurrentVerticalResolution) }\n",
        # Same payload guard as the change wait: ComputeHash's method error is
        # NON-terminating, so a truncated payload must be a structured error
        # rather than a silently stale digest (see the change-wait template).
        "    $pxLen = 0; if ($r.ImageData -ne $null) { $pxLen = $r.ImageData.Length }\n",
        "    $pxWant = 4 + (" + str(width) + " * " + str(height) + " * 2)\n",
        "    if ($pxLen -ne $pxWant) { throw ('thumbnail payload length mismatch: got ' + $pxLen + ' bytes, expected ' + $pxWant) }\n",
        "    $hash = ([System.BitConverter]::ToString($sha.ComputeHash($r.ImageData, 4, $r.ImageData.Length - 4)) -replace '-','').ToLowerInvariant()\n",
        "    $lastHash = $hash\n",
        # ONE clock read per poll, reused for both the window stamp and the
        # comparison: PS 5.1's DateTime granularity (~15.6 ms) would let a
        # fresh Get-Date read >= stable_ms on the very poll that OBSERVED the
        # change (stable_ms=1 is legal), reporting a mid-animation frame as
        # settled. Reusing $now pins the change poll's elapsed at exactly 0,
        # which is the WMI leg's behavior by construction.
        "    $now = Get-Date\n",
        "    if ($refHash -eq '') { $refHash = $hash; $lastChange = $now }\n",
        "    elseif ($hash -ne $refHash) { $refHash = $hash; $lastChange = $now; $moveSeen = $true }\n",
        "    if (($null -ne $lastChange) -and ((($now) - ($lastChange)).TotalMilliseconds -ge " + str(stable_ms) + ")) {\n",
        "        Write-Output ('STOP=stable POLLS=' + $polls + ' HASH=' + $hash + ' STABLE_MS=' + [int](($now) - ($lastChange)).TotalMilliseconds)\n",
        "        Write-Output ('FRAME=' + [Convert]::ToBase64String($r.ImageData))\n",
        "        break\n",
        "    }\n",
        "    if ($polls -ge " + str(max_polls) + " -or (Get-Date) -ge $deadline) {\n",
        "        if (($baseline -ne '') -and ($polls -gt 0) -and (-not $moveSeen)) { Write-Output ('STOP=unchanged POLLS=' + $polls + ' HASH=' + $hash) }\n",
        "        else { Write-Output ('STOP=deadline POLLS=' + $polls + ' HASH=' + $hash) }\n",
        "        break\n",
        "    }\n",
        "    Start-Sleep -Milliseconds " + str(interval_ms) + "\n",
        "}\n",
    ])


# ---------------------------------------------------------------------------
# folded-protocol stdout parsing
# ---------------------------------------------------------------------------

def _meta_lines(
    result: pswindows.PSResult,
) -> tuple[dict[str, str], str, dict[str, list[str]]]:
    """(tagged metadata, payload line, per-key ordered values) from a folded
    script's stdout.

    The folded scripts emit KEY=value metadata lines (VMID=, HEAD=, SIZES=,
    USED=, HEADX=, HEADY=, RC=) and, where the op returns a payload, the
    payload/op JSON as the final stdout line. Metadata lines are recognized by
    shape, so an op whose whole stdout is metadata (the mouse ops) keeps all of
    it; a response with no payload line at all is a structured error for the
    ops that need one, exactly as a malformed capture JSON is.

    The dict folds REPEATED keys last-wins (the pre-existing contract every
    single-value consumer relies on); the third element preserves every value
    in emission order per key (issue #83), so a 3-chunk keyboard response's
    ``RC=`` progression stays distinguishable from a loss — consumers that
    need the ordered view read ``all_values["RC"]`` instead of ``meta["RC"]``.
    """
    meta: dict[str, str] = {}
    all_values: dict[str, list[str]] = {}
    payload = ""
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        key, sep, value = line.partition("=")
        if sep and re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            stripped = value.strip()
            meta[key] = stripped
            all_values.setdefault(key, []).append(stripped)
        else:
            payload = line
    return meta, payload, all_values


def _parse_guid(meta: dict[str, str], vm_name: str) -> str:
    """The script-resolved GUID, re-validated through the same shape gate a
    host-resolved GUID passes (review PRR-028)."""
    guid = meta.get("VMID", "")
    if not guid:
        raise ConsoleError(f"VM '{vm_name}' resolved to an empty Id")
    try:
        return guestexec.validate_vm_guid(guid).lower()
    except ValueError as exc:
        raise ConsoleError(f"VM '{vm_name}' resolved to an invalid Id: {exc}") from None


def _validate_vmid_hint(result: pswindows.PSResult, vm_name: str) -> None:
    """Conditional host-side validation of a folded script's `VMID=` line
    (issues #82/#83): when the metadata carries the key, re-validate the
    resolved GUID through the same shape gate a host-resolved GUID passes and
    record the name->GUID hint; when the key is absent (an older-protocol
    response), skip silently — the op's own success path is unaffected. A
    present-but-garbage GUID raises ConsoleError here, BEFORE the caller can
    mistake the response for a verified success."""
    meta, _payload, _all_values = _meta_lines(result)
    if "VMID" in meta:
        guid = _parse_guid(meta, vm_name)
        note_name_guid_hint(vm_name, guid)


def _reject_non_int(value: object, name: str) -> None:
    """Bool-rejecting integer guard for caller-interpolated mouse inputs
    (issue #83): `type(v) is not int` rejects bools (True must never pass as
    1 — the `True in (1, 2)` membership hole) and non-integers (a string
    coordinate would otherwise ride the script as `$x = foo`). Mirrors the
    scancode guard's shape: a ValueError naming the reason, raised BEFORE any
    spawn."""
    if type(value) is not int:
        raise ValueError(
            f"{name} must be an integer (bools rejected); got {value!r}")


def _reject_non_int_button(button: object) -> None:
    """The button-flavored guard (issue #83): same bool-rejecting shape, worded
    for the five membership sites so the message names both the valid values
    and the bool rejection."""
    if type(button) is not int:
        raise ValueError(
            f"button must be 1 (left) or 2 (right), an integer (bools rejected); "
            f"got {button!r}")


def _parse_head(meta: dict[str, str]) -> tuple[int, int] | None:
    raw = meta.get("HEAD", "")
    if not raw or "x" not in raw:
        return None
    try:
        h, v = raw.split("x", 1)
        hi, vi = int(h), int(v)
    except ValueError:
        return None
    return (hi, vi) if hi > 0 and vi > 0 else None


def _parse_size(meta: dict[str, str], key: str) -> tuple[int, int] | None:
    raw = meta.get(key, "")
    if not raw or "x" not in raw:
        return None
    try:
        w, h = raw.split("x", 1)
        wi, hi = int(w), int(h)
    except ValueError:
        return None
    # A zero or negative dimension is as unusable as a malformed one: it would
    # decode a 0-byte (or negative-length) frame and mis-name the length
    # expectation, so the caller falls back exactly as it does when the line is
    # absent (the payload-length check then reports the real mismatch).
    return (wi, hi) if wi > 0 and hi > 0 else None


def _content_rect(
    frame_w: int, frame_h: int, head: tuple[int, int] | None,
) -> list[int] | None:
    """[left, top, right, bottom] (right/bottom EXCLUSIVE) of the
    non-letterbox pixels of a frame_w x frame_h capture on a head of the
    given resolution — None when the head is unknown (the key is then absent
    from the metadata; nothing is fabricated).

    Geometry-based (issue #125: an all-black payload cannot be pixel-scanned
    for bands) and live-calibrated (repro/geometry_calibration_20261109.json,
    a nine-size sweep on a 1920x1080 head incl. both 1-px boundary classes):
    FLOOR on the constrained dimension; bands top/left = floor(remainder/2),
    bottom/right = ceil(remainder/2). An exact-aspect frame is the full
    frame. The frozen C1 fixture (1024x768 @ 1920x1010 -> [0,115,1024,653])
    and every measured 1080-head row match this rule."""
    if not head or not head[0] or not head[1]:
        return None
    if frame_w * head[1] == frame_h * head[0]:
        return [0, 0, frame_w, frame_h]
    if frame_w * head[1] < frame_h * head[0]:
        # frame narrower than head: width-limited (letterbox bands top/bottom)
        ch = (frame_w * head[1]) // head[0]
        cw = frame_w
    else:
        # height-limited (letterbox bands left/right)
        cw = (frame_h * head[0]) // head[1]
        ch = frame_h
    top = (frame_h - ch) // 2
    left = (frame_w - cw) // 2
    return [left, top, left + cw, top + ch]


def _derived_height(width: int, head: tuple[int, int]) -> int:
    """height=0 derives the head's aspect for `width` (issue #125 AC4):
    ROUND — it maximizes the captured content area (floor would
    under-capture by one row on a fractional-aspect head; on such heads
    either choice can still leave a 1-px band, round simply wastes the
    fewest rows) — clamped to the 160..4096 window every capture dimension
    obeys."""
    return max(160, min(4096, round(width * head[1] / head[0])))


# ---------------------------------------------------------------------------
# internals
# ---------------------------------------------------------------------------

def _check_rc(result: pswindows.PSResult, ctx: str) -> pswindows.PSResult:
    try:
        return pswindows.check_result(result, ctx)
    except RuntimeError as exc:
        raise ConsoleError(str(exc)) from None


def _check_input_rc(
    result: pswindows.PSResult, ctx: str, vm_name: str,
) -> pswindows.PSResult:
    """_check_rc for console_input ops, plus the issue #77 stale-hint
    invalidation: when the folded script's identity guard fired (its marker
    names the GUID the resolver actually produced), refresh the hint map from
    that live GUID before surfacing the structured error, so the caller's
    retry locks on the identity the VM really has."""
    try:
        return pswindows.check_result(result, ctx)
    except RuntimeError as exc:
        message = str(exc)
        if "VM identity changed under name" in message:
            match = re.search(
                r"locked [0-9a-f-]+ but resolved ([0-9a-fA-F-]{36})", message)
            if match:
                note_name_guid_hint(vm_name, match.group(1))
        raise ConsoleError(message) from None


# ---------------------------------------------------------------------------
# transport selection (issue #45)
# ---------------------------------------------------------------------------

class _PsTiming:
    """Per-op PowerShell timing accumulator: one float per run_ps call the
    operation made (the vmident.resolve leg included).

    spawn_ms mixes two bases BY CONTRACT (issue #83, documented in README's
    console-transport section): the RESOLVE-leg entry is host-side wall-clock
    around vmident.resolve — including its policy check, the remote
    composition and the PowerShell slot wait — while every op-leg entry is the
    child's duration_ms, measured after the slot wait (the bounded wait is its
    own budget and must not consume the caller's script timeout). Both bases
    are numeric milliseconds and the entries stay in call order, so the count
    parity with the underlying run_ps calls is exact on every path."""

    __slots__ = ("spawn_ms",)

    def __init__(self) -> None:
        self.spawn_ms: list[float] = []


def _ps_timings(timing: _PsTiming) -> dict:
    return {"transport": "powershell", "spawn_ms": timing.spawn_ms}


def _wmi_timings(connect_ms: float, *phase_dicts: dict) -> dict:
    rebind = sum(float(t.get("rebind_ms", 0.0)) for t in phase_dicts)
    method = sum(float(t.get("method_ms", 0.0)) for t in phase_dicts)
    return {
        "transport": "wmi",
        "connect_ms": float(connect_ms),
        "rebind_ms": float(rebind),
        "method_ms": float(method),
    }


def _meta_timing(t0: float, ps_timing: _PsTiming | None, *, wmi: bool = False) -> dict:
    """The per-call `timing` block for an image tool's metadata (issue #20).

    Prefers the active audit operation's collector. That is the value the
    server records ONLY IF this snapshot is taken at the operation's end: a
    caller that runs further legs after it (evidence.capture_evidence's UI
    tree) must re-snapshot from the collector, or its metadata disagrees with
    the audit row for the same call (feedback PRR-007). With no collector (a
    direct module call — the consolebench operator CLI drives
    console.screenshot that way), the block is derived from the op's own
    accumulators so it is never a fabricated zero.

    `t0` is `time.monotonic()` taken at the op's entry, before transport
    selection; it is unused when a collector is active, because the collector's
    own `total_ms` wins.

    On the in-process WMI path no PowerShell process is started at all, so
    `ps_spawns`/`ps_ms` are honestly zero rather than defaults.
    """
    collector = timing_mod.current()
    if collector is not None:
        return collector.snapshot()
    total_ms = int((time.monotonic() - t0) * 1000)
    if wmi:
        return {**timing_mod.zeroed(), "total_ms": total_ms}
    spawns = list(ps_timing.spawn_ms) if ps_timing is not None else []
    return {
        "lock_wait_ms": 0,
        "ps_ms": int(sum(spawns)),
        "ps_spawns": len(spawns),
        "total_ms": total_ms,
        "ps_startup_ms": None,
        "psdirect_session_ms": None,
        "guest_ms": None,
    }


def _try_backend(cfg: Config) -> tuple[Any | None, float]:
    """(backend, connect_ms) when the in-process WMI transport can serve
    this call, (None, 0.0) otherwise.

    Selection: COM_AVAILABLE is read at CALL time via the module attribute
    (tests patch it). BackendUnavailable raised while constructing the
    backend (connect failure, unusable namespace) selects the PowerShell
    transport — as does a VM that the WMI plane cannot resolve. A WMIError
    from a backend METHOD never falls back: input must never double-send.
    """
    if not wmiconsole.COM_AVAILABLE:
        return None, 0.0
    t0 = time.monotonic()
    try:
        be = wmiconsole.backend(cfg)
    except wmiconsole.BackendUnavailable:
        return None, 0.0
    return be, (time.monotonic() - t0) * 1000.0


def _wmi_ref(be, cfg: Config, vm_name: str, vm_id: str) -> vmident.VMRef:
    """Resolve the VM in-process. BackendUnavailable propagates so the
    caller can select the PowerShell transport; WMIError becomes
    ConsoleError (mirrors vmident's ValueError surfacing). BackendUnavailable
    raised MID-OPERATION (after selection) is converted to ConsoleError by
    the op handlers together with WMIError — no mid-op transport switch."""
    try:
        return be.resolve_vm(cfg, vm_name=vm_name, vm_id=vm_id)
    except wmiconsole.WMIError as exc:
        # selection-time BackendUnavailable must PROPAGATE past here so the
        # caller's selection wrapper can fall back to PowerShell; only
        # WMIError (a resolution failure on a present plane) normalizes.
        raise ConsoleError(str(exc)) from None


def _resolve_ps(cfg: Config, vm_name: str, vm_id: str, timing: _PsTiming) -> vmident.VMRef:
    """vmident.resolve with the resolve leg's wall-clock recorded as one
    spawn_ms entry (vmident makes exactly one run_ps call per resolve, so
    the count parity with a recording run_ps stub is exact)."""
    t0 = time.monotonic()
    ref = vmident.resolve(cfg, vm_name=vm_name, vm_id=vm_id)
    timing.spawn_ms.append((time.monotonic() - t0) * 1000.0)
    return ref


def _run(
    cfg: Config,
    script: str,
    *,
    timeout_s: float | None = None,
    stdin_b64: str | None = None,
    payload_lines: int = 0,
    timing: _PsTiming | None = None,
):
    """console's PowerShell choke (issue #43): composes the remote hop from
    the CALLER's cfg before spawning; identity in local mode. The optional
    timing accumulator records one entry per spawn (issue #45).

    payload_lines is the number of stdin payload lines the script reads (issue
    #18: one folded process carries every chunk's base64 line). In remote mode
    the composer emits one $__pN read per line and forwards the values as
    scriptblock parameters; in local mode the script reads them itself.
    """
    if payload_lines and stdin_b64 is None:
        raise ValueError("payload_lines > 0 requires stdin_b64")
    script, stdin = pswindows.compose_remote(
        cfg, script,
        payload_lines=payload_lines,
        stdin_b64=stdin_b64,
    )
    if stdin is None:
        result = pswindows.run_ps(script, timeout_s=timeout_s)
    else:
        result = pswindows.run_ps(script, timeout_s=timeout_s, stdin_b64=stdin)
    if timing is not None:
        timing.spawn_ms.append(float(result.duration_ms))
    return result


def _decode_rgb565(raw: bytes, width: int, height: int) -> bytes:
    """Decode a thumbnail payload (4-byte opaque prefix + RGB565) to PNG.

    Retained for callers that want the encoded bytes. Raises ConsoleError on any
    length/structure mismatch — never returns a corrupt image.
    """
    return _decode_frame(raw, width, height).png


class Frame(PILImage.Image):
    """A decoded console frame together with the single encoding made for it.

    Every returned image used to cost two PNG encodes: one inside the decode and
    one in the server layer that re-opened those bytes. `encoded` is that one
    encoding, so the server reuses the bytes instead of encoding again and
    `save_path` writes exactly the bytes the caller receives. `mime` names the
    format it was made in — `image/png` unless the caller asked for jpeg or
    webp — and `png` remains the PNG-only view, read-only, available only when
    the frame IS a PNG.

    A frame IS a `PIL.Image.Image`, not a wrapper around one: `isinstance`
    checks, the context-manager protocol, numpy interop and every read method
    behave exactly as they did on the return value this replaced. `png` is
    read-only — reassigning it is refused — and is the encoding of the frame's
    own pixels, so a caller that mutates the image and then re-saves it gets
    different bytes, which is what the frame-invariant tests pin.

    Memory: the RASTER is derived from the encoding on the first pixel access
    (see `load`), so an untouched frame retains only the encoded bytes plus the
    handful of scalars PIL needs. Until something reads a pixel, no
    `width*height*3` buffer exists. Dimensions are still clamped to 160..4096
    at every entry point and at most two frames are retained per
    `capture_sequence`, so the worst case after materialisation is roughly
    50 MB per held frame at the ceiling.

    Build one with `Frame.from_image`, not by calling the constructor: the
    class deliberately does not override `PIL.Image.Image.__init__`.
    """

    _png: bytes
    _encoded: bytes
    _mime: str
    _quality: int | None
    # Ours, not PIL's: see `from_image` for why the memoisation flag cannot be
    # keyed on a PIL attribute across the declared `pillow>=10.0` floor.
    _raster_loaded: bool
    # Pillow 10's pixel-access cache, which its `__init__` initialises and
    # Pillow 12 removed. See `from_image`.
    pyaccess: object | None

    @classmethod
    def from_image(
        cls, img: PILImage.Image, mime: str = "image/png", quality: int | None = None
    ) -> Frame:
        """Wrap an already-decoded image, encoding it exactly once.

        Only the ENCODING is retained. The decoded `img` is read for the
        handful of scalars PIL needs before any pixel access (`mode`, `size`,
        `info`, `palette`) — none of which touch the raster — and is then
        released by the caller. The raster comes back from the encoding when
        `load()` runs.
        """
        frame = cls.__new__(cls)
        frame._encoded = _encode(img, mime, quality)
        frame._mime = mime
        frame._png = frame._encoded if mime == "image/png" else b""
        frame._quality = quality
        frame._mode = img.mode
        frame._size = img.size
        frame.palette = img.palette
        frame.info = dict(img.info)
        frame.readonly = 0
        frame._exif = None
        frame._im = None
        # Our OWN materialisation flag. Deliberately not derived from any PIL
        # attribute: PIL moved the raster from the plain `im` attribute (10.x)
        # to a property backed by `_im` (11+), so a guard keyed on either one
        # is version-specific. On the declared floor `pillow>=10.0` a guard
        # reading `_im` never fires, which re-decodes on every pixel access
        # and silently discards mutations.
        frame._raster_loaded = False
        # Pillow 10's `putpixel` reads `self.pyaccess`, which its `__init__`
        # sets to None; Pillow 12 dropped the attribute entirely. Building with
        # `__new__` bypasses that initialiser, so supply it. An attribute a
        # newer Pillow ignores is harmless; a missing one an older Pillow reads
        # is an AttributeError.
        frame.pyaccess = None
        return frame

    def load(self):
        """Materialise the raster from the encoding, exactly once.

        PIL calls `load()` before every pixel access — `getpixel`, `tobytes`,
        `save`, `resize`, `crop`, `convert`, the numpy protocol — so overriding
        it is the single place the raster comes into being, and no other part
        of the class has to know it was ever lazy. The encoding is decoded by
        Pillow's own loader for the format, which is the same decoder that
        produced it, so the pixels are identical to the ones the frame was
        built from.
        """
        if not self._raster_loaded:
            img = PILImage.open(io.BytesIO(self._encoded))
            img.load()
            # The construction-time `info` is the frame's own: `__dict__.update`
            # would replace it wholesale with the decoder's, so a consumer
            # reading `frame.info` before and after a pixel access would see two
            # different dicts. Keep ours.
            info = self.info
            self.__dict__.update(img.__dict__)
            self.info = info
            self._raster_loaded = True
        # Delegate the rest to PIL's own load(), which is idempotent and does
        # the per-version bookkeeping this class must not reimplement: Pillow
        # 10's `putpixel` reads `self.pyaccess`, which only `Image.load()` sets,
        # and Pillow 11+ wraps `_im` in a property that asserts it is not None.
        # Returning PIL's value also honours the documented
        # `-> PixelAccess | None` contract, so `px = img.load(); px[x, y]` works.
        return PILImage.Image.load(self)

    @classmethod
    def from_png(cls, png: bytes) -> Frame:
        """Rebuild a frame from a PNG encoding.

        `_rebuild_frame` handles the general case (any format), so the internal
        copy/deepcopy/pickle path no longer routes through here; this remains
        the explicit PNG entry point for a caller holding PNG bytes. Note that
        rebuilding re-encodes, so it is not a byte-identity guarantee for a
        frame that was created in another format.
        """
        return cls.from_image(PILImage.open(io.BytesIO(png)), "image/png")

    def __copy__(self) -> Frame:
        # PIL.Image.__copy__ returns a plain Image, which would silently drop
        # both the class and the encoding. Clone the raster and carry the
        # SAME encoding bytes across: a copy must not spend a second encode
        # and must not hand back different bytes (bytes are immutable, so
        # sharing them is safe). A copy needs pixels, so the source is
        # materialised here if it was still lazy.
        self.load()
        dup = Frame.__new__(Frame)
        dup.__dict__.update(self.__dict__)
        dup.im = self.im.copy()
        # `dup` now owns a real raster, so it is materialised in its own right.
        dup._raster_loaded = True
        # The copied dict carries the SOURCE's pixel-access cache, which is
        # bound to the source's raster and would alias it. Reset it so PIL
        # rebuilds one for the copy on its next access. Assigning None rather
        # than deleting: Pillow 10's `putpixel` reads the attribute, so it must
        # exist, and a newer Pillow that dropped it simply ignores it.
        dup.pyaccess = None
        return dup

    def __reduce__(self):
        return (_rebuild_frame, (self._encoded, self._mime, self._quality))

    @property
    def encoded(self) -> bytes:
        """The one encoding made for this frame, in the frame's own format."""
        return self._encoded

    @property
    def mime(self) -> str:
        """The MIME type of `encoded` (image/png, image/jpeg or image/webp)."""
        return self._mime

    @property
    def pil_format(self) -> str:
        """The Pillow save-format name for this frame ("PNG"/"JPEG"/"WEBP") —
        what `Image(data=..., format=...)` needs, derived from `mime` so the
        caller never reaches into the format table itself.

        An out-of-table mime is a code-level defect, so it raises ValueError
        (which `errors.classify` reports as `invalid`) rather than the bare
        KeyError that would otherwise surface as `error_class: "transport"`.
        """
        try:
            return _OUTPUT_FORMATS[_normalise_format(self._mime)][0]
        except KeyError:
            raise ValueError(
                f"no Pillow save format is registered for mime {self._mime!r}"
            ) from None

    @property
    def png(self) -> bytes:
        if self._mime != "image/png":
            raise AttributeError(
                f"Frame.png is only available for a PNG frame; this frame is "
                f"{self._mime}. Use Frame.encoded — encoding it a second time "
                f"as PNG would break the one-encode-per-image invariant."
            )
        return self._png

    @png.setter
    def png(self, value: bytes) -> None:
        raise AttributeError(
            "Frame.png is read-only: it is the single encoding of this frame's "
            "pixels. Mutate the image and re-save it instead."
        )


def _rebuild_frame(encoded: bytes, mime: str, quality: int | None = None) -> Frame:
    """Module-level rebuild target so a Frame pickles in its own format.

    The encoding is KEPT VERBATIM and becomes the frame's single encoding: a
    deepcopy or pickle of a frame must not spend a second encode and must not
    hand back different bytes. `quality` rides along so the rebuilt frame still
    knows what it was made with. The frame stays LAZY — `mode`/`size` are read
    from the encoding's header, which Pillow parses without decoding, so a
    pickled-and-restored frame costs no raster either.
    """
    img = PILImage.open(io.BytesIO(encoded))
    frame = Frame.__new__(Frame)
    frame._encoded = encoded
    frame._mime = mime
    frame._png = encoded if mime == "image/png" else b""
    frame._quality = quality
    frame._mode = img.mode
    frame._size = img.size
    frame.palette = img.palette
    frame.info = dict(img.info)
    frame.readonly = 0
    frame._exif = None
    frame._im = None
    frame._raster_loaded = False
    frame.pyaccess = None
    return frame


# Output formats: caller-facing name -> (Pillow save format, MIME type). "jpg"
# is an alias for "jpeg" because mcp's Image._get_mime_type derives the MIME
# type as f"image/{format.lower()}", which would otherwise publish the
# non-standard "image/jpg".
_OUTPUT_FORMATS: dict[str, tuple[str, str]] = {
    "png": ("PNG", "image/png"),
    "jpeg": ("JPEG", "image/jpeg"),
    "jpg": ("JPEG", "image/jpeg"),
    "webp": ("WEBP", "image/webp"),
}


def _encode(img: PILImage.Image, mime: str, quality: int | None = None) -> bytes:
    """Encode a decoded image once, in the format `mime` names.

    `quality` applies to the lossy formats only; PNG has no quality axis, so it
    is accepted and ignored there. A Pillow build without WebP support is a
    caller error, not a crash: the caller validates the format first.
    """
    pil_format = _OUTPUT_FORMATS[_normalise_format(mime)][0]
    buf = io.BytesIO()
    if pil_format == "PNG" or quality is None:
        img.save(buf, format=pil_format)
    else:
        img.save(buf, format=pil_format, quality=quality)
    return buf.getvalue()


def _normalise_format(mime: str) -> str:
    """Canonical key for a caller-supplied format/MIME name."""
    key = str(mime or "").strip().lower()
    if key.startswith("image/"):
        key = key[len("image/"):]
    return key


def _decode_frame(raw: bytes, width: int, height: int) -> Frame:
    """Decode a thumbnail payload to a frame carrying its single PNG encoding."""
    return Frame.from_image(_decode_rgb565_image(raw, width, height))


def _decode_rgb565_image(raw: bytes, width: int, height: int) -> PILImage.Image:
    """Decode a thumbnail payload (4-byte opaque prefix + RGB565) to a PIL image.

    Pillow's native raw decoder does the conversion in C. The output is
    byte-identical to the per-pixel loop this replaced for all 65,536 RGB565
    values, at roughly a hundredth of the cost.

    The length and structure checks run first and raise ConsoleError, because
    `frombuffer` reports a short buffer differently and the payload contract is a
    structured error, never an image.
    """
    expected = width * height * 2 + _PREFIX_LEN
    if len(raw) < _PREFIX_LEN:
        raise ConsoleError(
            f"thumbnail payload too short: {len(raw)} bytes (prefix alone is {_PREFIX_LEN})"
        )
    if len(raw) != expected:
        raise ConsoleError(
            f"thumbnail payload length mismatch: got {len(raw)} bytes, "
            f"expected {expected} ({width}x{height} RGB565 + {_PREFIX_LEN}-byte prefix)"
        )
    return PILImage.frombuffer(
        "RGB", (width, height), raw[_PREFIX_LEN:], "raw", "BGR;16", 0, 1
    )


def _frame_hash(raw: bytes) -> str:
    """SHA-256 of the PIXEL payload — the thumbnail bytes after the opaque
    4-byte prefix, which is exactly the domain `_decode_rgb565_image` decodes.

    Hashing the whole payload used to make an unchanged screen hash differently
    whenever the opaque prefix drifted, so a stored `baseline_hash` could stop
    matching a frame the agent already had. The prefix is outside the frame
    identity, so it is outside the hash. The in-guest poll loop hashes the same
    slice (`ComputeHash($r.ImageData, 4, ...)`) with the same canonical
    lowercase-hex encoding, so the two stay byte-identical.
    """
    return hashlib.sha256(raw[_PREFIX_LEN:]).hexdigest()


# The hash domain, stated so a consumer can tell a pixel-only hash from a
# whole-payload one. Both are 64 lowercase hex characters, so the shapes are
# indistinguishable: a `baseline_hash` recorded by a pre-0.4.0 build hashed
# the whole payload and can therefore never match, and without this marker
# that permanent mismatch is indistinguishable from a genuine screen change
# (poll 1 reports `changed: true` with an image). Record it beside the
# baseline and refuse a baseline from another domain.
HASH_DOMAIN = "sha256/pixels-after-4-byte-prefix"


def _changed_pixel_bytes(prev_raw: bytes | None, raw: bytes) -> int:
    """How many PIXEL bytes differ from the previous capture.

    Same domain as `frame_hash`: the payload after the 4-byte opaque prefix.
    Diffing the whole payload would put two change signals in one `frames[]`
    entry that disagree on exactly the prefix-drift input the pixel-only hash
    exists to handle — an identical `frame_hash` alongside a nonzero byte
    count, which reads as a contradiction to whoever is interpreting it.

    Two costs are avoided. The equal-payload case — an idle console, which is
    the common one — is a single C-level `memcmp` with no Python loop at all.
    When the payloads differ, the count is taken over fixed-size CHUNKS: an
    unchanged chunk is skipped by a single C-level `==`, so only the chunks
    that actually changed are walked. Inside a changed chunk the count uses
    `sum(map(operator.ne, ...))`, which is C-level on both sides and executes
    ZERO Python line events per byte — unlike the per-byte `zip` generator it
    replaced, which cost one line event per byte. So a change confined to one
    64 KiB chunk costs that chunk, and a change in every chunk costs the same
    C-level walk a whole-payload comparison always did.
    """
    if prev_raw is None:
        return 0
    a = prev_raw[_PREFIX_LEN:]
    b = raw[_PREFIX_LEN:]
    if len(a) != len(b):
        # The base implementation got this for free from a whole-payload
        # `zip(..., strict=True)`; chunking would otherwise let a trailing
        # length difference fall outside the last compared chunk and return a
        # silent prefix count. Both transports length-validate every frame
        # against the same fixed per-sequence dimensions, so this guards the
        # contract rather than a reachable path — but a silent 0 for mismatched
        # payloads is worse than a loud failure.
        raise ValueError(f"payload lengths differ: {len(a)} vs {len(b)}")
    if a == b:
        return 0
    # A chunk that divides evenly into the common frame sizes; 64 KiB keeps the
    # slice objects small and the boundary count negligible.
    chunk = 65536
    total = 0
    for start in range(0, len(a), chunk):
        piece_a = a[start:start + chunk]
        piece_b = b[start:start + chunk]
        if piece_a == piece_b:
            continue
        total += sum(map(operator.ne, piece_a, piece_b))
    return total


# ---------------------------------------------------------------------------
# output options (issue #19): format, quality, scale, crop, if_changed_from
#
# The caller's intent used to have nowhere to go: the tool declared no shaping
# parameter and the encode site hardcoded a whole-frame PNG. These options let
# the caller ask for a smaller payload, a region, or "only if it changed", and
# every one of them is validated here so an unsupported value is refused as
# `invalid` instead of being silently ignored.
# ---------------------------------------------------------------------------

def _validate_output_options(fmt: str, quality, scale) -> tuple[str, int | None, float | None]:
    """The frame-INDEPENDENT half of option validation: format, quality, scale.

    Split out so `screenshot` can run it BEFORE the capture. A bad format,
    quality or scale is a deterministic caller error, and charging a
    PowerShell spawn — which holds a `max_host_powershell` slot, or the whole
    WMI fallback chain — for it is avoidable. `crop` and the captured-
    dimension checks stay in `_resolve_output_options`, which runs after the
    capture because the fallback chain can hand back a size other than the one
    requested.
    """
    key = _normalise_format(fmt)
    if not fmt:
        # No format asked for: the PNG default, with no `format` echo key.
        mime = "image/png"
    elif not key:
        # A format the caller DID supply but that normalises away ("image/",
        # "  ") is not a default — it is a value we would otherwise ignore
        # while echoing "image/png" as if it had been honoured.
        raise ValueError(
            f"unsupported format {str(fmt)!r}; supported formats: "
            f"{', '.join(sorted({v[1] for v in _OUTPUT_FORMATS.values()}))}"
        )
    elif key in _OUTPUT_FORMATS:
        mime = _OUTPUT_FORMATS[key][1]
        # Both lossy formats are feature-detected: a Pillow built without
        # libjpeg or WebP would otherwise reach img.save and raise OSError,
        # which errors.classify reports as "transport" rather than the
        # "invalid" this module promises for an unsupported value.
        for feature, label in (("jpg", "jpeg"), ("webp", "webp")):
            if mime.endswith(f"/{label}") and not _PILFeatures.check(feature):
                raise ValueError(
                    f"format {label!r} is not supported by this Pillow build "
                    f"(PIL.features.check({feature!r}) is False)"
                )
    else:
        supported = ", ".join(sorted({v[1] for v in _OUTPUT_FORMATS.values()}))
        raise ValueError(
            f"unsupported format {str(fmt)!r}; supported formats: {supported}"
        )

    if quality is None:
        resolved_quality: int | None = None
    else:
        # bool is an int subclass; reject it explicitly so True cannot pass as 1.
        if isinstance(quality, bool) or not isinstance(quality, int):
            raise ValueError(f"quality must be an integer 1..100, got {quality!r}")
        if not (1 <= quality <= 100):
            raise ValueError(f"quality must be within 1..100, got {quality}")
        resolved_quality = quality

    if scale is None:
        resolved_scale: float | None = None
    else:
        if isinstance(scale, bool) or not isinstance(scale, (int, float)):
            raise ValueError(f"scale must be a number in (0, 1], got {scale!r}")
        if not (0 < float(scale) <= 1):
            raise ValueError(f"scale must be within (0, 1], got {scale}")
        resolved_scale = float(scale)

    return mime, resolved_quality, resolved_scale


def _validate_if_changed_from(if_changed_from: str) -> None:
    """The change-baseline is also frame-independent, so it fails fast too."""
    if if_changed_from and not re.fullmatch(r"[0-9a-f]{64}", if_changed_from):
        raise ValueError(
            "if_changed_from must be an empty string or a 64-char hex sha256"
        )


def _resolve_output_options(
    fmt: str,
    quality,
    scale,
    crop,
    frame_w: int,
    frame_h: int,
) -> tuple[str, int | None, float | None, tuple[int, int, int, int] | None]:
    """Validate and normalise the output options.

    Returns `(mime, quality, scale, crop_box)`. Raises `ValueError` — which
    `errors.classify` maps to `error_class: "invalid"` — for an unsupported
    format, a `quality` outside 1..100, a `scale` outside (0, 1], or a crop box
    that is empty or outside the frame. Nothing falls back silently: a rejected
    option never produces a differently-shaped image.

    `quality` is range-checked whatever the format — an out-of-range value is
    refused even for PNG — but it only has an effect on the lossy formats, so
    an in-range `quality` on a PNG frame is accepted and does nothing. The
    caller sees which options were applied because `_finish_screenshot` echoes
    each one that was supplied.

    The crop box is validated against the ACTUAL captured dimensions, because
    the fallback chain can hand back a size other than the one requested.
    """
    mime, resolved_quality, resolved_scale = _validate_output_options(
        fmt, quality, scale
    )

    if crop is None:
        resolved_crop: tuple[int, int, int, int] | None = None
    else:
        try:
            box = tuple(crop)  # type: ignore[arg-type]
        except TypeError:
            raise ValueError(
                f"crop must be a 4-element [left, top, right, bottom] box, got {crop!r}"
            ) from None
        if len(box) != 4 or any(
            isinstance(v, bool) or not isinstance(v, int) for v in box
        ):
            raise ValueError(
                f"crop must be four integers [left, top, right, bottom], got {crop!r}"
            )
        left, top, right, bottom = (int(v) for v in box)
        if not (0 <= left < right <= frame_w and 0 <= top < bottom <= frame_h):
            raise ValueError(
                f"crop box [{left}, {top}, {right}, {bottom}] is empty or outside "
                f"the {frame_w}x{frame_h} frame"
            )
        resolved_crop = (left, top, right, bottom)

    return mime, resolved_quality, resolved_scale, resolved_crop


def _shape_frame(
    img: PILImage.Image, scale, crop
) -> PILImage.Image:
    """Crop then scale a decoded image. Crop is in captured-frame pixels, so it
    runs first and `scale` then applies to the cropped result. `scale` of
    exactly 1.0 is a no-op, and the scaled dimension is never below one pixel."""
    if crop is not None:
        img = img.crop(crop)
    if scale is not None and scale != 1.0:
        w, h = img.size
        img = img.resize(
            (max(1, round(w * scale)), max(1, round(h * scale))),
            PILImage.Resampling.BOX,
        )
    return img


def _finish_screenshot(
    cfg: Config,
    raw: bytes,
    actual_w: int,
    actual_h: int,
    save_path: str,
    fmt: str,
    quality,
    scale,
    crop,
    if_changed_from: str,
    common: dict,
) -> tuple[Frame | None, dict]:
    """Hash, optionally short-circuit, then decode/crop/scale/encode once.

    Shared by both transports so the PowerShell and WMI legs cannot drift on
    the metadata contract. `frame_hash` is computed from the RAW capture — before
    crop, scale or format — so `if_changed_from` and `wait_frame_change` compare
    like with like whatever output options the caller picked.

    Returns `(None, meta)` with `unchanged: true` when `if_changed_from` matches;
    in that case no decode, no encode and no file write happen, and the metadata
    still carries the captured `width`/`height` — labelled as the captured size,
    since no output image exists to measure.

    Every option-echo key (`format`, `quality`, `scale`, `crop`) is emitted
    BEFORE the short-circuit and is gated on the caller having supplied that
    option, so an `unchanged: true` result is exactly as informative about the
    request as a changed one, and a request with no options produces the same
    key set on both paths (issue #19's "no option means identical metadata
    keys" constraint).
    """
    mime, resolved_quality, resolved_scale, crop_box = _resolve_output_options(
        fmt, quality, scale, crop, actual_w, actual_h
    )
    # `scale=1.0` is a no-op, so it is not a shaping request: a frame the
    # caller asked to leave alone must come back byte-identical to the base.
    shaped = crop_box is not None or (
        resolved_scale is not None and resolved_scale != 1.0
    )
    frame_hash = _frame_hash(raw)
    meta = dict(common)
    meta["frame_hash"] = frame_hash
    meta["prefix_hex"] = raw[:_PREFIX_LEN].hex()
    # `width`/`height` are the CAPTURED size here; the decode path below
    # overwrites them with the output size. On the unchanged path they stay
    # captured, because no output image exists.
    meta["width"] = actual_w
    meta["height"] = actual_h
    if fmt:
        meta["format"] = mime
    if resolved_quality is not None:
        meta["quality"] = resolved_quality
    if resolved_scale is not None:
        meta["scale"] = resolved_scale
    if crop_box is not None:
        meta["crop"] = list(crop_box)

    if if_changed_from:
        _validate_if_changed_from(if_changed_from)
        if if_changed_from == frame_hash:
            # The policy verdict must not depend on whether the frame
            # changed: check_host_write is a pure allow/deny, so running it
            # here costs nothing and keeps an out-of-roots save_path denied
            # on BOTH paths instead of silently allowed on a match.
            if save_path:
                policy.check_host_write(cfg, save_path)
                meta["save_path_skipped"] = (
                    "unchanged: no image was encoded, so no file was written"
                )
            return None, {**meta, "unchanged": True}

    # Decode to a bare image, shape it, then encode exactly once: routing the
    # shaped path through _decode_frame would encode a PNG that is immediately
    # discarded, which is the second encode issue #17 removed.
    img = _decode_rgb565_image(raw, actual_w, actual_h)
    if shaped:
        img = _shape_frame(img, resolved_scale, crop_box)
    frame = Frame.from_image(img, mime, resolved_quality)

    width, height = frame.size
    meta["width"] = width
    meta["height"] = height
    if shaped:
        # Compose onto the transport's head-resolution hint instead of
        # replacing it — the caller still needs to know how to reach head
        # space, and this is what tells them they can no longer do so
        # directly. `scale=1.0` is a no-op, so a frame byte-identical to the
        # base must not gain the warning at all.
        hint = meta.get("scale_note") or ""
        if crop_box is not None:
            # A crop offset has no head-space equivalent: _scale_to_head has
            # no crop term and mouse_move/click take no offset parameter, so
            # telling the caller to pass frame_width/frame_height here would
            # send them to a wrong head coordinate with an ok:true result.
            shaped_to = (
                f" and then scaled to {width}x{height}"
                if resolved_scale is not None and resolved_scale != 1.0
                else ""
            )
            meta["scale_note"] = (
                f"{hint} — this frame is CROPPED to "
                f"[{crop_box[0]}, {crop_box[1]}, {crop_box[2]}, {crop_box[3]}] of the "
                f"{actual_w}x{actual_h} capture{shaped_to}. "
                f"Its pixel coordinates have NO head-space equivalent (there is no "
                f"crop-offset parameter on the mouse tools), so do not pass them to "
                f"mouse_move/click — take an uncropped frame for pointer work."
            )
        else:
            meta["scale_note"] = (
                f"{hint} — this frame is SCALED to {width}x{height}, so its pixel "
                f"coordinates are NOT head-space coordinates. Pass "
                f"frame_width/frame_height matching the returned dimensions to the "
                f"mouse tools to scale them, or omit them to use head coordinates "
                f"directly."
            )
    if save_path:
        # check_host_write returns the CANONICAL path it just validated — the
        # realpath-resolved form, so every junction and symlink on the way has
        # already been followed once. Writing to THAT instead of re-traversing
        # the caller's string is what closes the check-then-use half of the
        # TOCTOU: the bytes land on the path the policy actually judged, not on
        # whatever the untrusted pathname resolves to a second time.
        canonical = policy.check_host_write(cfg, save_path)
        target = canonical.exists_prefix_resolved or save_path
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, exist_ok=True)
        # Write to a UNIQUE sibling temp file and replace, so a mid-write
        # failure cannot leave a truncated artifact where a complete one used
        # to be. The name carries the pid and a per-process counter because
        # two concurrent saves to the same path would otherwise open the same
        # ".mcp-partial" file and interleave their bytes; os.replace is atomic
        # on Windows, so the last writer wins with a complete image either way.
        tmp_path = f"{target}.{os.getpid()}-{next(_save_counter)}.mcp-partial"
        try:
            with open(tmp_path, "wb") as fh:
                fh.write(frame.encoded)
            os.replace(tmp_path, target)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        meta["saved_path"] = save_path
        # Only report a format the caller asked for: a default save writes a
        # PNG and must not add a key the base never emitted.
        if fmt:
            meta["saved_format"] = mime
    return frame, meta


def _capture_raw_with_meta(
    cfg: Config, prelude: str, width: int, height: int,
    timing: _PsTiming | None = None, ctx: str = "console screenshot",
) -> tuple[bytes, dict[str, str]]:
    """One self-contained capture plus its tagged metadata lines: the prelude
    binds $vmTarget (the PR #4 resolver by name or the GUID preamble by id),
    so a by-name frame resolves inside its own process and no separate GUID
    spawn is needed. The folded capture script reports the GUID it resolved
    (VMID=, issue #82) so the caller can pin a sequence's identity."""
    script = _folded_capture_script(prelude, width, height)
    result = _run(cfg, script, timeout_s=90, timing=timing)
    _check_rc(result, ctx)
    meta, payload_line, _all_values = _meta_lines(result)
    try:
        data = json.loads(payload_line)
        payload = base64.b64decode(data["imageDataB64"], validate=True)
    except (json.JSONDecodeError, KeyError, binascii.Error, ValueError) as exc:
        raise ConsoleError(f"{ctx} result parse failed: {exc}") from None
    expected = width * height * 2 + _PREFIX_LEN
    if len(payload) != expected:
        raise ConsoleError(
            f"{ctx} thumbnail payload length mismatch: "
            f"got {len(payload)}, expected {expected}"
        )
    return payload, meta


def _capture_raw(
    cfg: Config, prelude: str, width: int, height: int, timing: _PsTiming | None = None
) -> bytes:
    """One self-contained capture: the prelude binds $vmTarget (the PR #4
    resolver by name or the GUID preamble by id), so a by-name frame resolves
    inside its own process and no separate GUID spawn is needed."""
    payload, _ = _capture_raw_with_meta(cfg, prelude, width, height, timing)
    return payload


def _head_preflight_ps(
    cfg: Config, prelude: str, timing: _PsTiming | None = None,
) -> tuple[int, int] | None:
    """A head-only preflight (issue #125 AC5): one folded process that
    resolves the VM, reads Msvm_VideoHead and emits the explicit ``HEAD=``
    line — nothing else, so a refusal decided on its answer records ZERO
    positional scripts (a stale-frame refusal precedes any mouse input).

    Parsing takes the HEAD= meta line; when the line is absent the payload
    line is tried as a JSON ``{"horizontal", "vertical"}`` object (the mock
    transport's Msvm_VideoHead shape — production scripts always emit the
    meta line). Unknown head -> None; the CALLER decides whether that is a
    refusal (a citation cannot be compared) or a fall-through."""
    script = prelude + _VM_LOOKUP + _HEAD_LOOKUP + (
        "if ($vh) { Write-Output ('HEAD=' + $vh.CurrentHorizontalResolution "
        "+ 'x' + $vh.CurrentVerticalResolution) }\n"
    )
    result = _run(cfg, script, timeout_s=60, timing=timing)
    _check_rc(result, "console head preflight")
    meta, payload_line, _all_values = _meta_lines(result)
    head = _parse_head(meta)
    if head is None and payload_line:
        try:
            data = json.loads(payload_line)
            hi, vi = int(data["horizontal"]), int(data["vertical"])
            if hi > 0 and vi > 0:
                head = (hi, vi)
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            head = None
    return head


def _scale_to_head(
    x: int, y: int, frame_w: int, frame_h: int, head: tuple[int, int] | None,
    content_rect: list[int] | tuple[int, int, int, int] | None = None,
) -> tuple[int, int]:
    """Scale frame-space coordinates to head space. Errors loudly rather than
    clicking at an unverified position. When frame dims are omitted (0), the
    coordinates are taken as head-space directly — and the head must then be
    available to bound them.

    Issue #125: with `content_rect` (the capture's non-letterbox box), the
    mapping goes THROUGH the rect — offset into the rect, scaled by
    head/content size, rounded, clamped (the anchor's semantics applied
    rect-relative); a FULL-frame rect reproduces the base mapping exactly,
    including out-of-frame clamping. A point INSIDE the frame bounds but
    OUTSIDE the rect is a letterbox band and is refused: it has no head-space
    meaning."""
    # Defensive against contract-violating backends: head_resolution returns
    # None per contract, but a (None, None) pair (VM off, head reporting
    # nothing) must refuse here rather than TypeError mid-arithmetic — BOTH
    # paths below touch the head (scaling or bound-clamping), and all call
    # sites share this single guard.
    if not head or not head[0] or not head[1]:
        raise ConsoleError(
            "display head resolution unavailable: pass frame_width/frame_height "
            "equal to the display resolution to skip scaling"
        )
    if content_rect is not None:
        left, top, right, bottom = (int(v) for v in content_rect)
        if right <= left or bottom <= top:
            raise ValueError(
                f"content_rect [{left}, {top}, {right}, {bottom}] is empty; it "
                "must be a non-empty [left, top, right, bottom] box"
            )
        in_frame = (
            x >= 0 and y >= 0
            and (not frame_w or x < frame_w)
            and (not frame_h or y < frame_h)
        )
        if in_frame and (x < left or x >= right or y < top or y >= bottom):
            raise ConsoleError(_BAND_REFUSAL_MESSAGE)
        hx = round((x - left) * head[0] / (right - left))
        hy = round((y - top) * head[1] / (bottom - top))
        return max(0, min(hx, head[0] - 1)), max(0, min(hy, head[1] - 1))
    if frame_w or frame_h:
        if frame_w <= 0 or frame_h <= 0:
            raise ValueError("frame_width/frame_height must be positive when given")
        hx = round(x * head[0] / frame_w)
        hy = round(y * head[1] / frame_h)
        return max(0, min(hx, head[0] - 1)), max(0, min(hy, head[1] - 1))
    if head is None:
        raise ConsoleError(
            "display head resolution unavailable: pass frame_width/frame_height "
            "equal to the display resolution to skip scaling"
        )
    return max(0, min(x, head[0] - 1)), max(0, min(y, head[1] - 1))


def _scancodes_for_key(key: str) -> list[int]:
    """Named key -> scancode sequence (make+break; 0xE0 prefix for extended)."""
    name = key.strip().lower()
    entry = _KEY_SCANCODES.get(name)
    if entry is None:
        # Recovery surface: every supported name except the punctuation
        # aliases, comma-separated and sorted, then the aliases as a
        # space-separated trailing clause — a ", "-separated "," alias was
        # unreadable inside the comma list.
        names = sorted(set(_KEY_SCANCODES) - _PUNCT_ALIASES)
        raise ValueError(
            f"unknown key {key!r}; supported keys: {', '.join(names)}; "
            f"single-char aliases: {' '.join(sorted(_PUNCT_ALIASES))}"
        )
    make, brk = entry
    if name in _EXTENDED_KEYS:
        return [0xE0, make, 0xE0, brk]
    return [make, brk]


# Names the combo builder holds as modifiers (everything else in a combo
# is tapped in order).
_COMBO_MODIFIERS = frozenset((
    "ctrl", "alt", "shift", "leftctrl", "rightctrl", "leftalt", "rightalt",
    "leftshift", "rightshift", "win", "leftwin", "rightwin"))


def _scancodes_for_combo(keys: list[str]) -> list[int]:
    """Combo: modifier makes first, then each key in order, modifier breaks last.
    Modifiers go through the same extended-prefix rule as _scancodes_for_key
    (rightctrl/rightalt carry 0xE0 even as combo modifiers)."""
    mods = [k for k in keys if k.strip().lower() in _COMBO_MODIFIERS]
    rest = [k for k in keys if k not in mods]
    return _combo_codes(mods, rest)


def _combo_codes(mods: list[str], rest: list[str]) -> list[int]:
    """Encode an explicit modifier/rest split (press_key uses this so a
    modifier-named KEY is tapped, not silently reclassified as held)."""
    if not rest:
        raise ValueError("combo needs at least one non-modifier key")
    codes: list[int] = []

    def _mod_code(name: str, which: int) -> list[int]:
        n = name.strip().lower()
        codes_one = [_KEY_SCANCODES[n][which]]
        if n in _EXTENDED_KEYS:
            return [0xE0, codes_one[0]]
        return codes_one

    for m in mods:
        codes.extend(_mod_code(m, 0))
    for k in rest:
        codes.extend(_scancodes_for_key(k))
    for m in reversed(mods):
        codes.extend(_mod_code(m, 1))
    return codes


# ---------------------------------------------------------------------------
# public operations
# ---------------------------------------------------------------------------

def screenshot(
    cfg: Config,
    vm_name: str = "",
    width: int = 1024,
    height: int = 768,
    save_path: str = "",
    vm_id: str = "",
    fmt: str = "",
    quality=None,
    scale=None,
    crop=None,
    if_changed_from: str = "",
) -> tuple[Frame | None, dict]:
    """Capture the console; returns (frame, metadata). Caller wraps in
    MCP image content. Raises on failure (uniform list-form success shape).

    `fmt`, `quality`, `scale` and `crop` shape the returned image; `frame` is
    `None` with `unchanged: true` in the metadata when `if_changed_from` matches
    the current capture, in which case no image is decoded, encoded or written.

    `height=0` (issue #125 AC4) captures at the head's aspect for `width`
    (the derived size is carried as the literal request in the capture
    script); a non-zero height is byte-identical to the base path.

    The capture auto-registers in the module's citation registry at
    completion, inside the per-VM input lock (issue #126: no input can
    dispatch between the pixels and the registration, so a later guarded
    click citing this frame's `frame_hash` is fresh by construction).
    """
    if not (160 <= width <= 4096 and (height == 0 or 160 <= height <= 4096)):
        raise ValueError(
            "width/height must be within 160..4096 (height 0 derives the "
            "head's aspect for the width)"
        )
    # Fail fast on everything that does not need the captured dimensions, so a
    # deterministic caller error is refused as `invalid` before a PowerShell
    # spawn takes a max_host_powershell slot (or the WMI chain runs).
    _validate_output_options(fmt, quality, scale)
    _validate_if_changed_from(if_changed_from)
    t0 = time.monotonic()
    be, connect_ms = _try_backend(cfg)
    ref: vmident.VMRef | None = None
    if be is not None:
        try:
            ref = _wmi_ref(be, cfg, vm_name, vm_id)
        except wmiconsole.BackendUnavailable:
            be = None
    if be is not None:
        assert ref is not None
        with _input_lock(ref):
            return _screenshot_wmi(
                cfg, be, connect_ms, ref, width, height, save_path, t0,
                fmt, quality, scale, crop, if_changed_from,
            )
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing)
    if height == 0:
        # Head-only preflight (same parsing seam the mouse citations use):
        # one folded process reads the head so the capture script below
        # carries the literal derived size. A non-zero height never runs it.
        head0 = _head_preflight_ps(cfg, prelude, timing)
        if head0 is None:
            raise ConsoleError(
                "display head resolution unavailable: cannot derive the "
                "head-aspect height for height=0 (take an explicit height or "
                "retry once the head reports a resolution)"
            )
        height = _derived_height(width, head0)
    # One process for the whole capture: the chain (requested -> head native if
    # different -> 640x480 -> 320x240, duplicates removed) is built and looped
    # inside the script. The host timeout is the sum of the per-size budgets the
    # base allowed (four entries after de-duplication).
    script = _folded_screenshot_script(prelude, width, height)
    # PRR-002: the read locks on the hint-derived identity when one is
    # known, so a by-name read excludes a hinted input op on the same VM.
    with _input_lock(_console_lock_ref(vm_name, ref)):
        result = _run(cfg, script, timeout_s=90 * 4, timing=timing)
        _check_rc(result, "console screenshot")
        meta_lines, payload_line, _all_values = _meta_lines(result)
        guid = _parse_guid(meta_lines, vm_name or ref.name)
        note_name_guid_hint(vm_name or ref.name, guid)
        head = _parse_head(meta_lines)
        used_parsed = _parse_size(meta_lines, "USED")
        used = used_parsed or (width, height)
        try:
            data = json.loads(payload_line)
            raw = base64.b64decode(data["imageDataB64"], validate=True)
        except (json.JSONDecodeError, KeyError, binascii.Error, ValueError) as exc:
            raise ConsoleError(f"screenshot result parse failed: {exc}") from None
        actual_w, actual_h = used
        expected = actual_w * actual_h * 2 + _PREFIX_LEN
        if len(raw) != expected:
            raise ConsoleError(
                f"thumbnail payload length mismatch: got {len(raw)}, expected {expected} "
                f"for the {actual_w}x{actual_h} frame"
            )
        fallback_used = ""
        if used != (width, height):
            fallback_used = f"{width}x{height} failed; captured at {used[0]}x{used[1]}"
        common = {
            "vm_name": ref.name,
            "vm_id": guid,
            "fallback_used": fallback_used,
            # Issue #83: the USED= line is the only in-band report of which chain
            # size actually produced the payload; when it is absent or malformed
            # the dimensions below are an ASSUMPTION (the requested size), and
            # that degradation must be a result signal, not a silent rename.
            "used_fallback": used_parsed is None,
            "head_resolution": {"horizontal": head[0], "vertical": head[1]} if head else None,
            "scale_note": (
                "mouse tools accept frame_width/frame_height to scale image coords "
                f"to head space ({head[0]}x{head[1]})"
                if head else "head resolution unavailable: pass display resolution as frame dims"
            ),
            "capture_method": "GetVirtualSystemThumbnailImage (WMI root\\virtualization\\v2)",
            "captured_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "timings": _ps_timings(timing),
            "timing": _meta_timing(t0, timing),
        }
        # Issue #125: the letterbox content rect from the RAW (pre-shaping)
        # dimensions against the head AT CAPTURE; stamped into `common` ahead
        # of _finish_screenshot so it survives the unchanged short-circuit and
        # is NOT recomputed against shaped output dimensions. Key absent when
        # the head is unknown (never fabricated).
        rect = _content_rect(actual_w, actual_h, head)
        if rect is not None:
            common["content_rect"] = rect
        frame, meta = _finish_screenshot(
            cfg, raw, actual_w, actual_h, save_path, fmt, quality, scale, crop,
            if_changed_from, common,
        )
        register_capture(
            meta["frame_hash"],
            head_resolution=head,
            content_rect=rect,
            vm_name=ref.name,
            vm_id=guid,
            frame_size=(actual_w, actual_h),
            shaped=crop is not None or (scale is not None and scale != 1.0),
        )
    return frame, meta


def _screenshot_wmi(
    cfg: Config,
    be,
    connect_ms: float,
    ref: vmident.VMRef,
    width: int,
    height: int,
    save_path: str,
    t0: float = 0.0,
    fmt: str = "",
    quality=None,
    scale=None,
    crop=None,
    if_changed_from: str = "",
) -> tuple[Frame | None, dict]:
    """Screenshot over the in-process WMI backend: same metadata contract
    as the PowerShell path (the capture chain keeps its pre-existing
    per-size retry — same operation, next size). height=0 derives the
    head's aspect from be.head_resolution (no spawn); the caller holds the
    per-VM input lock around the whole capture-and-register region."""
    try:
        head, t_head = be.head_resolution(ref.id)
        if height == 0:
            if not head or not head[0] or not head[1]:
                raise ConsoleError(
                    "display head resolution unavailable: cannot derive the "
                    "head-aspect height for height=0 (take an explicit height or "
                    "retry once the head reports a resolution)"
                )
            height = _derived_height(width, head)
        chain: list[tuple[int, int]] = [(width, height)]
        if head and (width, height) != head:
            chain.append(head)
        chain.extend([(640, 480), (320, 240)])
        fallback_used = ""
        raw: bytes | None = None
        actual_w, actual_h = width, height
        phase_dicts = [t_head]
        for w, h in chain:
            try:
                raw, t = be.capture(ref.id, w, h)
                phase_dicts.append(t)
                actual_w, actual_h = w, h
                if (w, h) != chain[0]:
                    fallback_used = f"{chain[0][0]}x{chain[0][1]} failed; captured at {w}x{h}"
                break
            except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
                if (w, h) == chain[-1]:
                    raise ConsoleError(str(exc)) from None
                fallback_used = f"{chain[0][0]}x{chain[0][1]}: {exc}"
        assert raw is not None
        common = {
            "vm_name": ref.name,
            "vm_id": ref.id,
            "fallback_used": fallback_used,
            # Issue #83 key-set parity with the PowerShell leg (PRR-004: both
            # transports emit the same default metadata keys). There
            # `used_fallback` flags an absent/malformed USED= line making the
            # reported dimensions an assumption; this leg's chain loop sets
            # actual_w/actual_h from the capture that succeeded, so the
            # dimensions are always observed, never assumed — False is the
            # truthful constant.
            "used_fallback": False,
            "head_resolution": {"horizontal": head[0], "vertical": head[1]} if head else None,
            "scale_note": (
                "mouse tools accept frame_width/frame_height to scale image coords "
                f"to head space ({head[0]}x{head[1]})"
                if head else "head resolution unavailable: pass display resolution as frame dims"
            ),
            "capture_method": "GetVirtualSystemThumbnailImage (in-process WMI, issue #45)",
            "captured_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "timings": _wmi_timings(connect_ms, *phase_dicts),
            "timing": _meta_timing(t0, None, wmi=True),
        }
        rect = _content_rect(actual_w, actual_h, head)
        if rect is not None:
            common["content_rect"] = rect
        frame, meta = _finish_screenshot(
            cfg, raw, actual_w, actual_h, save_path, fmt, quality, scale, crop,
            if_changed_from, common,
        )
        register_capture(
            meta["frame_hash"],
            head_resolution=head,
            content_rect=rect,
            vm_name=ref.name,
            vm_id=ref.id,
            frame_size=(actual_w, actual_h),
            shaped=crop is not None or (scale is not None and scale != 1.0),
        )
        return frame, meta
    except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
        raise ConsoleError(str(exc)) from None


def get_display_info(cfg: Config, vm_name: str = "", vm_id: str = "") -> dict:
    be, connect_ms = _try_backend(cfg)
    ref: vmident.VMRef | None = None
    if be is not None:
        try:
            ref = _wmi_ref(be, cfg, vm_name, vm_id)
        except wmiconsole.BackendUnavailable:
            be = None
    if be is not None:
        assert ref is not None
        try:
            info, t = be.display_info(ref.id)
        except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
            raise ConsoleError(str(exc)) from None
        # Same normalization as the folded path: every response shape carries
        # mouse_ps2_present, absent meaning false.
        info.setdefault("mouse_ps2_present", False)
        return {
            "ok": True,
            **info,
            "vm_id": ref.id,
            "guest_channel": "ps_direct_unverified",
            "guest_channel_note": (
                "console input works from firmware/WinPE; PowerShell Direct requires a "
                "running supported guest OS with credentials — verify before switching"
            ),
            "vm_name": ref.name,
            "timings": _wmi_timings(connect_ms, t),
        }
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing)
    script = "\n".join([
        prelude,
        _VM_LOOKUP,
        _HEAD_LOOKUP,
        _KEYBOARD_LOOKUP_SOFT,
        _MOUSE_SYNTHETIC,
        "$mouse = $m | Select-Object -First 1\n",
        # Issue #83 (Design b, additive): the input ops fall back to the PS/2
        # mouse for button/scroll/click-at-current-position, so a VM whose
        # only mouse is PS/2 must not read as "nothing can act on the
        # console". The synthetic query above keeps feeding mouse_present;
        # this SystemName-scoped PS/2 query feeds the NEW key only — $m is
        # reused after $mouse captured the synthetic answer.
        _MOUSE_PS2,
        "$bootMs = $vm.OnTimeInMilliseconds\n",
        "$bootEpoch = [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - "
        "[int64]($bootMs / 1000))\n",
        "Write-Output ('EPOCH=' + $bootEpoch)\n",
        "Write-Output ('VMID=' + $vmTarget)\n",
        "[PSCustomObject]@{\n",
        "    enabled_state = $vm.EnabledState\n",
        "    head_horizontal = if ($vh) { $vh.CurrentHorizontalResolution } else { $null }\n",
        "    head_vertical = if ($vh) { $vh.CurrentVerticalResolution } else { $null }\n",
        "    keyboard_present = [bool]$kb\n",
        "    keyboard_enabled = if ($kb) { $kb.EnabledState } else { $null }\n",
        "    mouse_present = [bool]$mouse\n",
        "    mouse_enabled = if ($mouse) { $mouse.EnabledState } else { $null }\n",
        "    mouse_ps2_present = [bool]$m\n",
        "} | ConvertTo-Json -Compress\n",
    ])
    result = _run(cfg, script, timeout_s=60, timing=timing)
    _check_rc(result, "console display info")
    meta_lines, payload_line, _all_values = _meta_lines(result)
    guid = _parse_guid(meta_lines, vm_name or ref.name)
    note_name_guid_hint(vm_name or ref.name, guid)
    try:
        data = json.loads(payload_line)
    except json.JSONDecodeError as exc:
        raise ConsoleError(f"display info parse failed: {exc}") from None
    data["vm_id"] = guid
    # Host-side normalization: every response shape carries the field (a
    # folded response from an older script, or the WMI-shape stubs tests use,
    # has no mouse_ps2_present key — absence means "no PS/2 mouse reported",
    # never "unknown").
    data["mouse_ps2_present"] = bool(data.get("mouse_ps2_present", False))
    # The host-side boot boundary (issue #28): optional in the parse — folded
    # responses without the EPOCH= line keep the legacy result shape.
    if meta_lines.get("EPOCH"):
        try:
            data["boot_epoch"] = int(meta_lines["EPOCH"])
        except ValueError:
            pass
    data["guest_channel"] = "ps_direct_unverified"
    data["guest_channel_note"] = (
        "console input works from firmware/WinPE; PowerShell Direct requires a "
        "running supported guest OS with credentials — verify before switching"
    )
    data["timings"] = _ps_timings(timing)
    return {"ok": True, **data, "vm_name": ref.name}


def type_text(cfg: Config, vm_name: str = "", text: str = "", vm_id: str = "",
              secret_ref: str = "", assume_lock: bool = False) -> dict:
    policy.require_category(cfg, "console_input", f"type text into '{vm_name}' console")
    if secret_ref and text:
        raise ValueError(
            "secret_ref and text are mutually exclusive; pass exactly one"
        )
    if secret_ref:
        text = _resolve_secret(cfg, secret_ref)
    if not text:
        raise ValueError("text is required")
    if any(ord(c) > 127 for c in text):
        raise ValueError("text must be ASCII; use hyperv_console_type_scancodes for other input")
    be, connect_ms = _try_backend(cfg)
    ref: vmident.VMRef | None = None
    if be is not None:
        try:
            ref = _wmi_ref(be, cfg, vm_name, vm_id)
        except wmiconsole.BackendUnavailable:
            be = None
    if be is not None:
        assert ref is not None
        chunks = [text[i:i + 512] for i in range(0, len(text), 512)]
        calls = 0
        chars = 0
        phase_dicts: list[dict] = []
        with (nullcontext() if assume_lock else _input_lock(ref)):
            for i, chunk in enumerate(chunks):
                try:
                    _bump_input(ref)
                    _r, t = be.type_text(ref.id, chunk)
                except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
                    # PRR-105 (review round 2, R1): a failing chunk names
                    # delivered-so-far (every earlier chunk is a full 512-char
                    # chunk) so a caller's retry resumes instead of duplicating
                    # guest input — same shape as the scancodes sibling below.
                    raise ConsoleError(
                        f"leg {i + 1}/{len(chunks)} failed; {chars} of "
                        f"{len(text)} characters delivered by the earlier legs: {exc}"
                    ) from None
                phase_dicts.append(t)
                calls += 1
                chars += len(chunk)
                if i < len(chunks) - 1:
                    time.sleep(0.05)
        return {
            "ok": True, "chunks": calls, "chars": len(text), "vm_name": ref.name,
            **({"secret_typed": True} if secret_ref else {}),
            "timings": _wmi_timings(connect_ms, *phase_dicts),
        }
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing, guarded=True)
    chunks = [text[i:i + 512] for i in range(0, len(text), 512)]
    # Text rides stdin as UTF-8 base64 — never in the script, argv, or error
    # records (CLIXML errors quote script lines). Every chunk is one stdin line
    # and the loop reads one line per iteration.
    # Remote mode: the composer's preamble read the lines and forwarded them as
    # scriptblock parameters ($__p0.., collected into $payloads) because a remote
    # block cannot read local stdin; local mode keeps the inline read.
    # Issue #81: each remote payload line costs ~165 argv characters of composed
    # command line (the $__pN read, the param() entry, the -ArgumentList entry
    # and the $payloads entry) and the spawnable line is capped at
    # _CMDLINE_CHAR_LIMIT (32766) — 163
    # chunks already overflow. Oversized text therefore composes MULTIPLE
    # sequential commands, each carrying a contiguous chunk range (all delivered
    # in order under one input lock); the reported chunk count stays the TOTAL.
    remote = pswindows.hyperv_host(cfg) is not None
    if remote:
        groups = [
            chunks[i:i + pswindows.REMOTE_PAYLOAD_LINES_CAP]
            for i in range(0, len(chunks), pswindows.REMOTE_PAYLOAD_LINES_CAP)
        ]
        read_expr = "$payloads[$i]"
    else:
        groups = [chunks]
        read_expr = "[Console]::In.ReadLine()"
    call = (
        "$text = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("
        + read_expr + "))\n"
        "    $r = Invoke-CimMethod -InputObject $kb -MethodName TypeText "
        "-ErrorAction Stop -Arguments @{ AsciiText = $text }\n"
        "    if ($r.ReturnValue -ne 0) { throw ('TypeText failed with ReturnValue=' "
        "+ $r.ReturnValue + ' at chunk ' + ($i+1) + '/' + $n) }\n"
        "    Write-Output ('RC=' + $r.ReturnValue + ' CHUNK=' + ($i+1) + '/' + $n)\n"
        "    if ($i -lt $n - 1) { Start-Sleep -Milliseconds 50 }\n"
    )
    with (nullcontext() if assume_lock else _input_lock(ref)):
        delivered_chunks = 0
        for gi, group in enumerate(groups):
            if gi:
                # pacing between composed commands mirrors the in-script
                # inter-chunk sleep (let the Hyper-V input buffer drain)
                time.sleep(0.05)
            _bump_input(ref)
            payload_init = (
                "$payloads = @("
                + ", ".join(f"$__p{i}" for i in range(len(group)))
                + ")\n"
            ) if remote else ""
            script = "\n".join([
                prelude,
                _VM_LOOKUP,
                _KEYBOARD_LOOKUP,
                _VMID_EMIT_LINE,
                payload_init,
                "$n = " + str(len(group)),
                "for ($i = 0; $i -lt $n; $i++) {",
                call,
                "}",
            ])
            result = _run(
                cfg,
                script,
                timeout_s=90,
                stdin_b64="\n".join(pswindows.utf8_b64(chunk) for chunk in group),
                payload_lines=len(group),
                timing=timing,
            )
            # PRR-105: a failing leg names delivered-so-far (every full chunk
            # is 512 chars) so a caller's retry resumes instead of duplicating
            # guest input; the underlying error text is appended.
            try:
                _check_input_rc(result, "console type_text", vm_name)
                _validate_vmid_hint(result, vm_name or ref.name)
            except ConsoleError as exc:
                raise ConsoleError(
                    f"leg {gi + 1}/{len(groups)} failed; about "
                    f"{delivered_chunks * 512} characters delivered by earlier "
                    f"legs: {exc}"
                ) from None
            delivered_chunks += len(group)
    return {
        "ok": True, "chunks": len(chunks), "chars": len(text), "vm_name": ref.name,
        **({"secret_typed": True} if secret_ref else {}),
        "timings": _ps_timings(timing),
    }


def _resolve_secret(cfg: Config, secret_ref: str) -> str:
    """Resolve a ``secret_ref`` host-side through the read policy (issue #130).

    The resolved value is typed but never returned, logged, or echoed:
    ``credentials.resolve_secret_ref`` enforces the env:/file: shape, the
    ``env:`` leg reads the process environment, and the ``file:`` leg goes
    through ``policy.check_host_read`` (host_read_roots) — an arbitrary host
    file typed into the guest is an exfiltration channel, so the guard is
    mandatory.
    """
    from pathlib import Path

    from . import credentials

    def _guard(path: str) -> str:
        policy.check_host_read(cfg, path)
        try:
            return Path(path).read_text(encoding="utf-8-sig")
        except OSError as exc:
            from .credentials import CredentialError
            raise CredentialError(f"secret file {path!r} is unreadable: {exc}") from None
        except UnicodeDecodeError as exc:
            from .credentials import CredentialError
            raise CredentialError(f"secret file {path!r} is not decodable as UTF-8 (UTF-16 is common on Windows editors): {exc}") from None

    return credentials.resolve_secret_ref(
        secret_ref, guard=_guard,
        allowed_env=cfg.secret_env_names,
        denied_env=_denied_env_names(cfg),
    )


def _denied_env_names(cfg: Config) -> set[str]:
    """The server's own credential/token variables: never typeable into a
    guest even when the secret_env_names allowlist matches them (final
    critic Critical 1; PR-144 review SEC-03 adds the operations HMAC key
    and the per-VM credential-profile password variables)."""
    names = {
        "HYPERV_MCP_HTTP_TOKEN",
        (cfg.http.token_env or "").strip().upper(),
        (cfg.operations.key_env or "").strip().upper(),
    }
    names |= {name.strip().upper() for name in cfg.http.agents.values()}
    for profile in getattr(cfg, "credential_profiles", ()) or ():
        for attr in ("password_env", "victim_password_env"):
            value = getattr(profile, attr, "") or ""
            names.add(value.strip().upper())
    return {name for name in names if name}


def lock_state(cfg: Config, vm_name: str = "", vm_id: str = "") -> dict:
    """Report the console lock state from the guest's process table
    (issue #130): ``locked`` when LogonUI.exe is running in the guest's
    session, ``unlocked`` when the process is absent, ``unknown`` when the
    process-table leg fails (unsupported guest OS, credentials, transport).
    Evidence names what the verdict came from. Replaces the retired
    screenshot-byte-size guess (#130 Why: a compressed file size is
    content-confounded evidence). Read-only: no destructive category (like
    screenshot/get_display_info — the VM allowlist is the gate)."""
    from .credentials import CredentialError, resolve_guest

    ref = vmident.resolve(cfg, vm_name=vm_name, vm_id=vm_id)
    # Console-SESSION scoping (PR-144 review SEC-01): Get-Process is
    # machine-wide, so a LogonUI left in a disconnected RDP/logon session
    # would read as locked while the console is unlocked — and unlock would
    # then type the secret into the unlocked desktop's foreground window.
    # Scope to the active console session: the session that owns the
    # interactive explorer; a guest without explorer cannot be unlocked
    # anyway, so answer unknown rather than machine-wide.
    script = (
        "$expl = Get-Process -Name explorer -ErrorAction SilentlyContinue | "
        "Select-Object -First 1; "
        "if ($null -eq $expl) { 'UNKNOWN' } else { "
        "$p = Get-Process -Name LogonUI -ErrorAction SilentlyContinue | "
        "Where-Object { $_.SessionId -eq $expl.SessionId } | "
        "Select-Object -First 1; "
        "if ($null -ne $p) { 'LOCKED' } else { 'UNLOCKED' } }"
    )
    try:
        cred = resolve_guest(vm_name=ref.name)
        result = guestexec.guest_run_ps(cfg, vm_name=ref.name, script=script,
                                        cred=cred, timeout_ms=20000)
    except CredentialError as exc:
        return {
            "ok": True, "state": "unknown", "vm_name": ref.name,
            "evidence": f"process-table leg unavailable: {exc}",
        }
    if not result.get("ok"):
        return {
            "ok": True, "state": "unknown", "vm_name": ref.name,
            "evidence": (
                "process-table leg failed: "
                + str(result.get("error") or result.get("stderr") or "unknown error")[:200]
            ),
        }
    stdout = str(result.get("stdout") or "").strip()
    # Exact-token match: 'UNLOCKED' CONTAINS 'LOCKED', so substring
    # containment would report every unlocked guest as locked (reviewer
    # R2). The script emits exactly one bare token on its last line.
    token = stdout.splitlines()[-1].strip().upper() if stdout.strip() else ""
    if token == "LOCKED":
        state, evidence = "locked", "LogonUI.exe present in the guest session"
    elif token == "UNLOCKED":
        state, evidence = "unlocked", (
            "LogonUI.exe absent from the active console session"
        )
    elif token == "UNKNOWN":
        state, evidence = "unknown", (
            "no explorer process found — the active console session could "
            "not be determined, so the lock verdict is not machine-readable"
        )
    else:
        state, evidence = "unknown", f"unrecognized process-table output: {stdout[:120]!r}"
    return {"ok": True, "state": state, "evidence": evidence, "vm_name": ref.name}


def unlock(cfg: Config, vm_name: str = "", secret_ref: str = "",
           vm_id: str = "") -> dict:
    """One-attempt console unlock (issue #130).

    Refuses with ``not_locked`` (no input sent) when the console is already
    unlocked or the state is unknown; otherwise sends exactly one wake
    press (Escape), types the resolved secret, submits with Enter, and
    verifies through the lock state AND a frame change — the desktop must
    visibly change. One attempt per call; a still-locked result is
    ``unlock_failed`` with no retry. Limitation: the password field is not
    explicitly focused — the wake press plus the guest's default focus
    must land the caret there; explicit focus needs the UIA helper
    (#136/#129).
    """
    policy.require_category(cfg, "console_input", f"unlock '{vm_name}' console")
    if not secret_ref:
        raise ValueError("secret_ref is required to type the logon secret")
    # Resolve ONCE, before any input: a fail-closed secret leg and the typed
    # value must be the same read (a second read could diverge mid-call).
    value = _resolve_secret(cfg, secret_ref)
    state = lock_state(cfg, vm_name=vm_name, vm_id=vm_id)
    if state.get("state") != "locked":
        raise ConsoleError(
            f"not_locked: the console is {state.get('state')!r} "
            f"({state.get('evidence')}) — refusing to send logon input"
        )
    ref = vmident.resolve(cfg, vm_name=vm_name, vm_id=vm_id)
    _before_frame, before_meta = screenshot(cfg, vm_name=ref.name)
    before_hash = str(before_meta.get("frame_hash") or "")
    # The wake/type/submit plan is ONE atomic console-input plan: a single
    # _input_lock acquisition spans all three legs (assume_lock=True lets
    # the callees skip their own acquisition — vmlocks are NOT reentrant),
    # so a concurrent console op cannot interleave keystrokes into the
    # typed secret (PR-144 review CONC-01/BASE-01).
    with _input_lock(ref):
        press_key(cfg, vm_name=ref.name, key="escape", assume_lock=True)
        type_text(cfg, vm_name=ref.name, text=value, assume_lock=True)
        press_key(cfg, vm_name=ref.name, key="enter", assume_lock=True)
    # Verification polls up to _UNLOCK_VERIFY_DEADLINE_S (a slow logon keeps
    # LogonUI up through Welcome long after the password was accepted), and
    # succeeds at the FIRST unlocked sample with a changed frame — a fixed
    # single sample reported false unlock_failed (PR-144 review BASE-03).
    deadline = time.monotonic() + _UNLOCK_VERIFY_DEADLINE_S
    final_state = "locked"
    after_hash = before_hash
    while time.monotonic() < deadline:
        time.sleep(_UNLOCK_VERIFY_INTERVAL_S)
        _after_frame, after_meta = screenshot(cfg, vm_name=ref.name)
        after_hash = str(after_meta.get("frame_hash") or "")
        final = lock_state(cfg, vm_name=ref.name)
        final_state = str(final.get("state") or "unknown")
        if final_state == "unlocked":
            break
    frame_changed = bool(before_hash and after_hash and before_hash != after_hash)
    if final_state != "unlocked" or not frame_changed:
        raise ConsoleError(
            "unlock_failed: one attempt was made and the console is "
            f"{final_state!r} with frame_changed={frame_changed} — no retry "
            "is sent (repeated wrong attempts lock the guest account out)"
        )
    return {
        "ok": True, "state": "unlocked", "vm_name": ref.name,
        "attempts": 1,
        "evidence": (
            f"LogonUI.exe absent after submit; frame changed "
            f"{before_hash[:12]}… -> {after_hash[:12]}…"
        ),
    }


def _select_backend_and_ref(cfg: Config, vm_name: str, vm_id: str) -> tuple[Any | None, float, vmident.VMRef | None]:
    """Shared selection preamble for input ops: (backend, connect_ms, ref)
    with be=None when the PowerShell transport is selected. Policy checks
    stay in the callers (a denied name must reach neither transport)."""
    be, connect_ms = _try_backend(cfg)
    ref = None
    if be is not None:
        try:
            ref = _wmi_ref(be, cfg, vm_name, vm_id)
        except wmiconsole.BackendUnavailable:
            be = None
    return be, connect_ms, ref


def _resolve_pointer_citation(
    frame_hash: str, vm_name: str, vm_id: str,
) -> dict:
    """Resolve a mouse tool's cited capture (issue #125 AC5): the hash must
    be registered for THIS VM by this server process, and a shaped capture
    (cropped/scaled output) has no head-space mapping, so it refuses pointer
    citations outright. Returns the registry record (content_rect and
    head_resolution thread into the mapping)."""
    record = _lookup_capture(frame_hash, _ledger_key(vm_name, vm_id))
    if record is None:
        raise ConsoleError(
            f"unknown capture citation: {frame_hash} is not a capture this "
            "server process registered for that VM"
        )
    if record["shaped"]:
        raise ConsoleError(
            "shaped frame has no head-space mapping; cite an unshaped capture"
        )
    return record


def _check_cited_head(record: dict, current: tuple[int, int] | None) -> None:
    """Refuse a citation whose recorded head differs from the current head
    (issue #125 AC5): mapping through a rect captured at another head
    resolution would place the click wrong. Both heads known is the refusal
    condition; an unknown current head falls through to the positional op's
    own head-unavailable error."""
    rec_head = record["head_resolution"]
    if rec_head is not None and current is not None and tuple(rec_head) != tuple(current):
        raise ConsoleError(
            f"stale frame: the cited capture was taken at head "
            f"{rec_head[0]}x{rec_head[1]} but the current head is "
            f"{current[0]}x{current[1]} — recapture and cite the fresh frame"
        )


def _citation_domain(
    record: dict | None, frame_width: int, frame_height: int,
) -> tuple[int, int, list[int] | None]:
    """The unified citation-domain resolution (PRR-001/007/011): a resolved
    citation — a `frame_hash` capture or the commit guard's
    `verified_frame_hash` record — DEFAULTS omitted frame_width/frame_height
    from the record's frame_size (the coordinates were observed on THAT
    frame; without the default, head-space coordinates would be silently
    reinterpreted through the rect-relative mapping) and supplies the
    record's content_rect for the band refusal + rect mapping exactly as the
    sequence path threads it. A cited record without a frame_size cannot
    default the domain and refuses, naming the requirement. A null record
    (no citation given) changes nothing — the zero-spawn, no-citation path
    keeps its base semantics."""
    if record is None:
        return frame_width, frame_height, None
    if not (frame_width or frame_height):
        size = record["frame_size"]
        if size is None:
            raise ConsoleError(
                "frame_width/frame_height are required when citing this "
                "capture: it was registered without a frame_size, so its "
                "pixel domain cannot be defaulted (pass the dimensions the "
                "coordinates were observed at)"
            )
        frame_width, frame_height = int(size[0]), int(size[1])
    return frame_width, frame_height, record["content_rect"]


def _commit_guard_freshness(
    record: dict, what: str = "capture", tail: str | None = None,
    last: int | None = None,
) -> None:
    """The guard's freshness leg (issue #126 AC2): a verification captured
    at-or-before the most recent input dispatch to that VM proves nothing
    about the current selection. Scoped: the input ledger counts inputs
    dispatched through THIS server process only.

    ``what``/``tail`` parameterize ONLY the message noun and the scope
    disclaimer so the receipt channel (issue #140) can make a
    channel-accurate claim — a receipt has NO live-frame re-check leg, and
    borrowing the capture text would falsely promise the pixels leg as a
    backstop. The DEFAULTS reproduce the #126 text byte-for-byte (the
    frozen guard/sequence suites pin those words; both transport checkers
    and the sequence legs call through here for the hash channel).

    ``last`` lets a caller widen the freshness comparison beyond the record's
    own ``vm_key`` — the receipt channel passes
    ``_input_seq_any_identity`` so an in-flight cold by-name dispatch cannot
    leave a GUID-keyed receipt falsely fresh (see that helper). When None the
    comparison reads the record's own key (the unchanged #126 capture path)."""
    if last is None:
        last = _last_input_seq_for(record["vm_key"])
    if record["seq"] <= last:
        if tail is None:
            tail = ("the input ledger is per-server-process; a cross-process "
                    "input that changed the pixels is still caught by the "
                    "live-frame check")
        raise ConsoleError(
            f"stale verification: the cited {what} predates the most recent "
            f"input dispatched through this server process ({tail})")


def _commit_guard_record(
    verified_frame_hash: str, ref: vmident.VMRef, width: int, height: int,
) -> dict:
    """The guard's citation + pixel-domain leg shared by both transports:
    the cited hash must be a registered capture of THIS VM, fresh against the
    input ledger, and registered at exactly the caller's (width, height) —
    the live verification below hashes that pixel domain, so any other size
    could never match (C9)."""
    if not verified_frame_hash:
        raise ConsoleError(
            "commit_unverified: a guarded click must cite a fresh "
            "verified_frame_hash (take a capture after the last input and "
            "cite its frame_hash)"
        )
    # PRR-029: the caller-cited pixel domain is re-validated against the
    # 160..4096 window every capture dimension obeys — the live verification
    # spawns a real capture at these dimensions, so an out-of-window pair
    # must refuse here rather than ride the script unvalidated.
    if not (160 <= width <= 4096 and 160 <= height <= 4096):
        raise ConsoleError(
            "commit_unverified: the commit guard's frame_width/frame_height "
            f"must be within 160..4096 (the live verification hashes that "
            f"pixel domain); got {width}x{height}"
        )
    record = _lookup_capture(
        verified_frame_hash, _ledger_key(ref.name, ref.id))
    if record is None:
        raise ConsoleError(
            "commit_unverified: the cited verification is unknown to this "
            "server process's capture registry (captures auto-register; cite "
            "a frame_hash this process returned)"
        )
    _commit_guard_freshness(record)
    if record["frame_size"] is not None and record["frame_size"] != (width, height):
        raise ConsoleError(
            "commit_unverified: the cited verification was registered at "
            f"{record['frame_size'][0]}x{record['frame_size'][1]}, not the "
            f"{width}x{height} pixel domain of this click — the live check "
            "hashes the click's own frame size"
        )
    return record


def _commit_guard_receipt(verified_state_receipt: str, ref: vmident.VMRef) -> None:
    """The guard's receipt-citation leg (issue #140, the #126 In-list's
    second channel): the cited id must be a state-read receipt THIS process
    minted for THIS VM (tuple-keyed lookup) and be fresh against the shared
    input ledger. Raises the commit_unverified family on any miss; returns
    after the freshness leg — the caller audits (allow-path only) and
    dispatches. NO frame_width/frame_height demand and NO live capture: a
    state read has no pixel domain (root-cause boundary 4); its attestation
    is the ledger ordering alone."""
    key = _ledger_key(ref.name, ref.id)
    record = _lookup_state_receipt(verified_state_receipt, key)
    if record is None:
        raise ConsoleError(
            "commit_unverified: the cited state receipt is unknown to this "
            "server process's receipt registry (a UIA read tool mints "
            "receipts; cite a state_receipt this process returned)")
    _commit_guard_freshness(
        record, what="state read",
        tail=("the input ledger is per-server-process; the receipt channel "
              "has no live-state re-check leg"),
        last=_input_seq_any_identity(ref.name, ref.id))


def _commit_guard_live_mismatch(live_hash: str, verified_frame_hash: str) -> None:
    if live_hash != verified_frame_hash:
        raise ConsoleError(
            f"commit_unverified: the live frame hash {live_hash} does not "
            f"match the cited verification {verified_frame_hash}")


def _commit_guard_check_ps(
    cfg: Config, ref: vmident.VMRef, prelude: str, timing: _PsTiming,
    frame_width: int, frame_height: int, verified_frame_hash: str,
    verified_state_receipt: str = "",
) -> None:
    """The full guard flow for the PowerShell transport, INSIDE the held
    input lock (issue #126): freshness against the ledger, then a live
    capture at the caller's cited (frame_width, frame_height) — the cited
    verification's pixel domain — through the ALREADY-HELD internal capture
    seam (no re-entry of the per-VM lock; vmlocks refuses same-thread
    re-entry). On success the decision is audited and the caller dispatches.

    The receipt branch (issue #140) comes FIRST: a state-read citation
    verifies through the ledger only — no pixel domain, no live capture
    (C22/C7 pin that the hash branch keeps taking its capture leg and the
    receipt branch never does). click() has already refused the both-
    channels citation, so the branches are exclusive here."""
    if verified_state_receipt:
        _commit_guard_receipt(verified_state_receipt, ref)
        _audit_commit_guard(ref.name)
        return
    if not (frame_width and frame_height):
        raise ConsoleError(
            "commit_unverified: the commit guard requires frame_width/"
            "frame_height (the cited capture's pixel domain)"
        )
    _commit_guard_record(verified_frame_hash, ref, frame_width, frame_height)
    raw, _meta = _capture_raw_with_meta(
        cfg, prelude, frame_width, frame_height, timing,
        ctx="console commit guard verification",
    )
    _commit_guard_live_mismatch(_frame_hash(raw), verified_frame_hash)
    _audit_commit_guard(ref.name)


def _commit_guard_check_wmi(
    be, ref: vmident.VMRef,
    frame_width: int, frame_height: int, verified_frame_hash: str,
    verified_state_receipt: str = "",
) -> None:
    """The WMI-transport twin of _commit_guard_check_ps: the live capture is
    be.capture at the cited size, under the caller's held input lock. The
    receipt branch mirrors the PS twin exactly (issue #140 C22: same
    citation, same refusal family, same audit-once, and be.capture is NEVER
    called on the receipt path)."""
    if verified_state_receipt:
        _commit_guard_receipt(verified_state_receipt, ref)
        _audit_commit_guard(ref.name)
        return
    if not (frame_width and frame_height):
        raise ConsoleError(
            "commit_unverified: the commit guard requires frame_width/"
            "frame_height (the cited capture's pixel domain)"
        )
    _commit_guard_record(verified_frame_hash, ref, frame_width, frame_height)
    try:
        raw, _t = be.capture(ref.id, frame_width, frame_height)
    except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
        raise ConsoleError(str(exc)) from None
    _commit_guard_live_mismatch(_frame_hash(raw), verified_frame_hash)
    _audit_commit_guard(ref.name)


def press_key(
    cfg: Config, vm_name: str = "", key: str = "", modifiers: list[str] | None = None, vm_id: str = "",
    assume_lock: bool = False,
) -> dict:
    policy.require_category(cfg, "console_input", f"press {key} on '{vm_name}' console")
    # A bare key press has no modifiers to hold, so it encodes through the
    # plain key path — otherwise a modifier-named key (win, ctrl, ...) would
    # be rejected by the combo builder as modifier-only (issue #25: a bare
    # win press must reach the guest).
    if not modifiers:
        codes = _scancodes_for_key(key)
    else:
        # The key argument is ALWAYS the tapped key, even when it shares a
        # name with a modifier (win+ctrl holds ctrl and taps win) — the
        # modifiers list is what gets held (issue #25 review: role swap).
        held = [m for m in modifiers if m.strip().lower() in _COMBO_MODIFIERS]
        tapped = [key] + [m for m in modifiers if m not in held]
        codes = _combo_codes(held, tapped)
    be, connect_ms, ref = _select_backend_and_ref(cfg, vm_name, vm_id)
    if be is not None and ref is not None:
        return _send_scancodes_locked(cfg, ref, codes, be=be, connect_ms=connect_ms,
                                      assume_lock=assume_lock)
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing, guarded=True)
    return _send_scancodes_locked(cfg, ref, codes, timing=timing, prelude=prelude)


def key_combo(cfg: Config, vm_name: str = "", keys: list[str] | None = None, vm_id: str = "") -> dict:
    policy.require_category(cfg, "console_input", f"send combo {keys!r} on '{vm_name}' console")
    if not keys:
        raise ValueError("keys list is required")
    be, connect_ms, ref = _select_backend_and_ref(cfg, vm_name, vm_id)
    if be is not None and ref is not None:
        codes = _scancodes_for_combo(keys)
        return _send_scancodes_locked(cfg, ref, codes, be=be, connect_ms=connect_ms)
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing, guarded=True)
    codes = _scancodes_for_combo(keys)
    return _send_scancodes_locked(cfg, ref, codes, timing=timing, prelude=prelude)


def type_scancodes(cfg: Config, vm_name: str = "", scancodes: list[int] | None = None, vm_id: str = "") -> dict:
    policy.require_category(cfg, "console_input", f"send {len(scancodes or [])} scancodes to '{vm_name}' console")
    if not scancodes:
        raise ValueError("scancodes list is required")
    for code in scancodes:
        if type(code) is not int or not (0 <= code <= 255):
            raise ValueError(f"scancodes must be integers 0..255 (bools rejected); got {code!r}")
    be, connect_ms, ref = _select_backend_and_ref(cfg, vm_name, vm_id)
    if be is not None and ref is not None:
        return _send_scancodes_locked(cfg, ref, list(scancodes), be=be, connect_ms=connect_ms)
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing, guarded=True)
    return _send_scancodes_locked(cfg, ref, list(scancodes), timing=timing, prelude=prelude)


def _send_scancodes_locked(
    cfg: Config,
    ref: vmident.VMRef,
    codes: list[int],
    be=None,
    connect_ms: float = 0.0,
    timing: _PsTiming | None = None,
    prelude: str | None = None,
    assume_lock: bool = False,
) -> dict:
    chunks = [codes[i:i + 64] for i in range(0, len(codes), 64)]
    if be is not None:
        sent = 0
        phase_dicts: list[dict] = []
        # assume_lock=True: the caller (hyperv_console_unlock) already holds
        # the console input lock so its whole wake/type/submit plan is
        # atomic; vmlocks are NOT reentrant (probe-proven), so the callee
        # must not re-acquire (PR-144 review CONC-01).
        with (nullcontext() if assume_lock else _input_lock(ref)):
            for i, chunk in enumerate(chunks):
                try:
                    _bump_input(ref)
                    _r, t = be.type_scancodes(ref.id, chunk)
                except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
                    # PRR-105/CUB2-2: on leg failure the error names how many
                    # complete legs delivered; within-leg progress is not
                    # recovered, so a retry re-types the failed leg's
                    # remaining input — keep payloads under one leg where
                    # duplication matters.
                    raise ConsoleError(
                        f"leg {i + 1}/{len(chunks)} failed; {sent} of "
                        f"{len(codes)} codes delivered by the earlier legs: {exc}"
                    ) from None
                phase_dicts.append(t)
                sent += len(chunk)
                if i < len(chunks) - 1:
                    time.sleep(0.02)  # pacing: let the Hyper-V input buffer drain
        return {
            "ok": True, "scancodes_sent": sent, "chunks": len(chunks),
            "vm_name": ref.name, "timings": _wmi_timings(connect_ms, *phase_dicts),
        }
    assert prelude is not None, "the PowerShell path requires the $vmTarget prelude"
    with (nullcontext() if assume_lock else _input_lock(ref)):
        # Issue #81: the seed line grows ~4 script chars per code (~10.7 argv
        # chars after base64), so one folded process cannot carry an unbounded
        # array — the composed command line passes the 32766-character spawn
        # budget (_CMDLINE_CHAR_LIMIT) near ~2465 codes. Ordinary inputs (<=
        # _SCANCODES_PER_SCRIPT codes) stay the EXACT single folded script the
        # D-02 chunk-expression pins; oversized arrays split into consecutive
        # processes, each carrying a contiguous slice as its own seed, delivered
        # in order under this one input lock. `chunks` below stays the TOTAL
        # 64-window count and scancodes_sent the total delivered.
        sent = 0
        # CUB2-4: iterate the legs lazily — the leg count is derived once
        # (ceil of len(codes)/_SCANCODES_PER_SCRIPT, exactly what the eager
        # list's len() was) and each slice is built inline by the generator,
        # so no full `slices` list is materialized on top of `chunks`;
        # delivered behavior and the leg-failure messages are unchanged.
        leg_count = (len(codes) + _SCANCODES_PER_SCRIPT - 1) // _SCANCODES_PER_SCRIPT
        legs = (
            codes[i:i + _SCANCODES_PER_SCRIPT]
            for i in range(0, len(codes), _SCANCODES_PER_SCRIPT)
        )
        for si, sl in enumerate(legs):
            if si:
                time.sleep(0.02)  # pacing: let the Hyper-V input buffer drain
            _bump_input(ref)
            result = _run(cfg, _scancodes_script(prelude, sl), timeout_s=90, timing=timing)
            # PRR-105/CUB2-2: on leg failure the error names how many
            # complete legs delivered; within-leg progress is not recovered,
            # so a retry re-types the failed leg's remaining input — keep
            # payloads under one leg where duplication matters. The
            # underlying error text is appended.
            try:
                _check_input_rc(result, "console scancodes", ref.name)
                _validate_vmid_hint(result, ref.name)
            except ConsoleError as exc:
                raise ConsoleError(
                    f"leg {si + 1}/{leg_count} failed; {sent} of "
                    f"{len(codes)} codes delivered by the earlier legs: {exc}"
                ) from None
            sent += len(sl)
    out = {"ok": True, "scancodes_sent": sent, "chunks": len(chunks), "vm_name": ref.name}
    if timing is not None:
        out["timings"] = _ps_timings(timing)
    return out


def _scancodes_script(prelude: str, codes: list[int]) -> str:
    """One folded type_scancodes process over a slice of the code array.
    Scancodes ride IN the script as ONE flat code array and the loop slices
    its 64-code window per chunk (a nested array-of-arrays is not safe here:
    PS 5.1 flattens @(@(a,b)) for a single chunk, which would send one byte).
    Unlike typed text they carry no stdin read, which keeps the pinned
    ReadLine census at exactly one emission inside type_text. `$n` is the
    64-window count for THIS script's slice."""
    chunks = [codes[i:i + 64] for i in range(0, len(codes), 64)]
    call = "\n".join([
        "$lo = $i * 64",
        "    $hi = [math]::Min($lo + 63, $chunks.Count - 1)",
        "    $r = Invoke-CimMethod -InputObject $kb -MethodName TypeScancodes "
        "-ErrorAction Stop -Arguments @{ ScanCodes = [byte[]]$chunks[$lo..$hi] }",
        "    if ($r.ReturnValue -ne 0) { throw ('TypeScancodes failed with ReturnValue=' "
        "+ $r.ReturnValue + ' at chunk ' + ($i+1) + '/' + $n) }",
        "    Write-Output ('RC=' + $r.ReturnValue + ' CHUNK=' + ($i+1) + '/' + $n)",
        "    if ($i -lt $n - 1) { Start-Sleep -Milliseconds 20 }",
    ]) + "\n"
    return "\n".join([
        prelude,
        _VM_LOOKUP,
        _KEYBOARD_LOOKUP,
        _VMID_EMIT_LINE,
        "$chunks = @(" + ",".join(str(c) for c in codes) + ")",
        "$n = " + str(len(chunks)),
        "for ($i = 0; $i -lt $n; $i++) {",
        call,
        "}",
    ])


def mouse_move(
    cfg: Config, vm_name: str = "", x: int | None = None, y: int | None = None,
    frame_width: int = 0, frame_height: int = 0, vm_id: str = "",
    frame_hash: str = "",
) -> dict:
    # x/y are semantically REQUIRED (PRR-014): omission must not silently
    # mean (0,0) — a real SetAbsolutePosition(0,0). Checked before any
    # policy/spawn so the invalid call costs nothing.
    if x is None or y is None:
        raise ValueError("x and y are required")
    # Issue #83: bool-rejecting type guards ahead of the positivity check (a
    # string dim would die there with a TypeError; a bool dim would PASS it —
    # True <= 0 is False — and interpolate into the script).
    _reject_non_int(x, "x")
    _reject_non_int(y, "y")
    _reject_non_int(frame_width, "frame_width")
    _reject_non_int(frame_height, "frame_height")
    if (frame_width or frame_height) and (frame_width <= 0 or frame_height <= 0):
        raise ValueError("frame_width/frame_height must be positive when given")
    if frame_hash and not re.fullmatch(r"[0-9a-f]{64}", frame_hash):
        raise ValueError("frame_hash must be an empty string or a 64-char hex sha256")
    policy.require_category(cfg, "console_input", f"move mouse on '{vm_name}' console")
    be, connect_ms, ref = _select_backend_and_ref(cfg, vm_name, vm_id)
    # Issue #125 AC5: an optional cited capture. The citation resolves BEFORE
    # any input script exists; a shaped capture and an unknown hash refuse
    # here, and the recorded-vs-current head compare refuses a stale frame.
    record = (
        _resolve_pointer_citation(frame_hash, vm_name, (ref.id if ref else vm_id))
        if frame_hash else None
    )
    # PRR-001/011: the citation's pixel domain — omitted frame dims default
    # from the record's frame_size (a record without one refuses naming the
    # requirement) and the record's content_rect threads into the mapping.
    frame_width, frame_height, cited_rect = _citation_domain(
        record, frame_width, frame_height)
    if be is not None and ref is not None:
        try:
            with _input_lock(ref):
                head, t_head = be.head_resolution(ref.id)
                if record is not None:
                    _check_cited_head(
                        record, head if head and head[0] and head[1] else None)
                hx, hy = _scale_to_head(
                    x, y, frame_width, frame_height, head, content_rect=cited_rect)
                _bump_input(ref)
                _r, t = be.mouse_move(ref.id, hx, hy)
        except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
            raise ConsoleError(str(exc)) from None
        return {
            "ok": True, "operation": f"move to ({hx},{hy})", "vm_name": ref.name,
            "head_x": hx, "head_y": hy,
            "timings": _wmi_timings(connect_ms, t_head, t),
        }
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing, guarded=True)
    if record is not None:
        # Stale-head preflight (issue #125 AC5): a separate head-only folded
        # process — never the positional script — so a refusal records zero
        # positional scripts.
        current = _head_preflight_ps(cfg, prelude, timing)
        _check_cited_head(record, current)
        # Host-side band refusal pre-dispatch (AC3): validate the mapping
        # through the cited rect before anything spawns that could move the
        # pointer. The script repeats the arithmetic in-band (the head is
        # only authoritative in-script), but a band point dies HERE.
        rec_head = record["head_resolution"] or current
        if rec_head is not None:
            _scale_to_head(
                x, y, frame_width, frame_height, rec_head, content_rect=cited_rect)
    script = _folded_mouse_positional_script(
        prelude, x, y, frame_width, frame_height, click=False, button=1,
        content_rect=cited_rect,
        cited_head=record["head_resolution"] if record is not None else None,
    )
    with _input_lock(ref):
        _bump_input(ref)
        result = _run(cfg, script, timeout_s=90, timing=timing)
    _check_input_rc(result, "console mouse move", vm_name)
    meta_lines, _payload, _all_values = _meta_lines(result)
    if "VMID" in meta_lines:
        guid = _parse_guid(meta_lines, vm_name or ref.name)
        note_name_guid_hint(vm_name or ref.name, guid)
    hx = _require_int(meta_lines, "HEADX", "mouse move")
    hy = _require_int(meta_lines, "HEADY", "mouse move")
    return {
        "ok": True, "operation": f"move to ({hx},{hy})", "vm_name": ref.name,
        "head_x": hx, "head_y": hy,
        "timings": _ps_timings(timing),
    }


def click(
    cfg: Config, vm_name: str = "", x: int | None = None, y: int | None = None,
    frame_width: int = 0, frame_height: int = 0, button: int = 1, vm_id: str = "",
    frame_hash: str = "", commit_guard: bool = False, verified_frame_hash: str = "",
    verified_state_receipt: str = "",
) -> dict:
    # Issue #83 guards before anything spawns: a bool button passes the
    # membership check (True in (1, 2)) and interpolates as ButtonIndex =
    # True; string coords/dims interpolate or die at the positivity check
    # with the wrong exception type.
    _reject_non_int_button(button)
    if (x is None) != (y is None):
        raise ValueError("x and y must be given together")
    if x is not None and y is not None:
        _reject_non_int(x, "x")
        _reject_non_int(y, "y")
    _reject_non_int(frame_width, "frame_width")
    _reject_non_int(frame_height, "frame_height")
    if frame_hash and not re.fullmatch(r"[0-9a-f]{64}", frame_hash):
        raise ValueError("frame_hash must be an empty string or a 64-char hex sha256")
    if verified_frame_hash and not re.fullmatch(r"[0-9a-f]{64}", verified_frame_hash):
        raise ValueError("verified_frame_hash must be an empty string or a 64-char hex sha256")
    if not commit_guard and verified_frame_hash:
        raise ValueError("verified_frame_hash requires commit_guard=True")
    # Issue #140 (the receipt channel) — the citation discipline mirrors
    # the frame-hash rules. NO format gate here or downstream: registry
    # membership is the citation's security property (a malformed string
    # citation refuses through the structured commit_unverified family, as
    # the #140 contract's never-minted sentinel freezes); the isinstance
    # guard exists so a truthy non-str fails as a clean ValueError naming
    # the parameter instead of a TypeError leaking out of the registry
    # lookup (falsy non-str values fall through as an absent citation, the
    # same posture as the frame-hash channel's falsy handling).
    if verified_state_receipt and not isinstance(verified_state_receipt, str):
        raise ValueError(
            "verified_state_receipt must be a string state_receipt id")
    if not commit_guard and verified_state_receipt:
        raise ValueError("verified_state_receipt requires commit_guard=True")
    if commit_guard and verified_frame_hash and verified_state_receipt:
        raise ValueError(
            "commit_guard accepts exactly one verification channel: "
            "verified_state_receipt is mutually exclusive with "
            "verified_frame_hash (cite one, not both)")
    if commit_guard and (x is None or y is None):
        # PRR-015: a guarded click-at-current-position has no point to
        # band-check or map through the cited pixel domain, so the guard is
        # NOT supported there — fail CLOSED, mirroring the sequence wording
        # (a silently unverified commit click is worse than a rejection).
        raise ValueError(
            "commit_guard/verified_frame_hash are not supported on a click "
            "without x/y coordinates (click-at-current-position has no "
            "point to verify); give x/y or drop the guard")
    policy.require_category(cfg, "console_input", f"click on '{vm_name}' console")
    if button not in (1, 2):
        raise ValueError("button must be 1 (left) or 2 (right)")
    if (frame_width or frame_height) and (frame_width <= 0 or frame_height <= 0):
        raise ValueError("frame_width/frame_height must be positive when given")
    be, connect_ms, ref = _select_backend_and_ref(cfg, vm_name, vm_id)
    # Issue #125 AC5: citation resolution precedes everything positional —
    # unknown hash / shaped capture refuse here, the recorded-vs-current
    # head compare refuses a stale frame, and the cited content_rect threads
    # into the mapping (band points refuse, host-side, pre-dispatch).
    record = (
        _resolve_pointer_citation(frame_hash, vm_name, (ref.id if ref else vm_id))
        if frame_hash else None
    )
    if record is None and commit_guard and verified_frame_hash:
        # Guard-only citation (PRR-007): fetch the verification's record
        # once BEFORE the guard check so its frame_size and content_rect
        # define the click's pixel domain exactly like a frame_hash
        # citation — the guard itself keeps its freshness/live-hash
        # semantics inside the lock.
        record = _resolve_pointer_citation(
            verified_frame_hash, vm_name, (ref.id if ref else vm_id))
    # PRR-001/011: the citation's pixel domain — omitted frame dims default
    # from the record's frame_size (a record without one refuses naming the
    # requirement) and the record's content_rect threads into the mapping.
    frame_width, frame_height, cited_rect = _citation_domain(
        record, frame_width, frame_height)
    cited_head = record["head_resolution"] if record is not None else None
    if be is not None and ref is not None:
        try:
            with _input_lock(ref):
                # PRR-018 (review round 2, F3): a resolved citation's head
                # compare runs BEFORE the guard check — parity with the PS
                # ordering (the head preflight precedes the guard flow) — so
                # a head-refused click refuses stale BEFORE any guard
                # decision is audited (disposition by the first refusing
                # leg; NEW-13's no-coordinates compare rides here too).
                head = None
                t_head: dict = {}
                if record is not None:
                    raw_head, t_head = be.head_resolution(ref.id)
                    head = raw_head if raw_head and raw_head[0] and raw_head[1] else None
                    _check_cited_head(record, head)
                if commit_guard:
                    # Issue #126: verify INSIDE the locked region, before any
                    # mouse input — freshness against the input ledger, then a
                    # live capture at the cited pixel domain hashed against
                    # the citation. A refusal here sends no input at all.
                    # Issue #140: the receipt citation branches inside the
                    # same locked region (ledger-only, no capture leg).
                    _commit_guard_check_wmi(
                        be, ref, frame_width, frame_height, verified_frame_hash,
                        verified_state_receipt=verified_state_receipt)
                extra: dict = {}
                if x is not None and y is not None:
                    if record is None:
                        head, t_head = be.head_resolution(ref.id)
                    hx, hy = _scale_to_head(
                        x, y, frame_width, frame_height, head, content_rect=cited_rect)
                    _bump_input(ref)
                    _r, t = be.mouse_click(ref.id, button, hx, hy)
                    extra = {"head_x": hx, "head_y": hy}
                else:
                    _bump_input(ref)
                    _r, t = be.mouse_click(ref.id, button)
        except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
            raise ConsoleError(str(exc)) from None
        return {
            "ok": True, "operation": f"click button {button}", "vm_name": ref.name,
            "timings": _wmi_timings(connect_ms, t_head, t), **extra,
        }
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing, guarded=True)
    if x is not None and y is not None:
        if record is not None:
            # Stale-head preflight + host-side band refusal (issue #125):
            # both die on a head-only (or no) script — a refusal records
            # ZERO positional scripts, so no mouse input is ever sent.
            current = _head_preflight_ps(cfg, prelude, timing)
            _check_cited_head(record, current)
            rec_head = record["head_resolution"] or current
            if rec_head is not None:
                _scale_to_head(
                    x, y, frame_width, frame_height, rec_head, content_rect=cited_rect)
        script = _folded_mouse_positional_script(
            prelude, x, y, frame_width, frame_height, click=True, button=button,
            content_rect=cited_rect, cited_head=cited_head,
        )
        with _input_lock(ref):
            if commit_guard:
                # Issue #126: the guard flow INSIDE the held lock, before the
                # positional script is dispatched (the live capture runs on
                # the already-held internal seam — no lock re-entry).
                # Issue #140: the receipt branch verifies ledger-only inside
                # the same locked region before any dispatch.
                _commit_guard_check_ps(
                    cfg, ref, prelude, timing,
                    frame_width, frame_height, verified_frame_hash,
                    verified_state_receipt=verified_state_receipt)
            _bump_input(ref)
            result = _run(cfg, script, timeout_s=90, timing=timing)
        _check_input_rc(result, "console mouse click", vm_name)
        meta_lines, _payload, _all_values = _meta_lines(result)
        if "VMID" in meta_lines:
            guid = _parse_guid(meta_lines, vm_name or ref.name)
            note_name_guid_hint(vm_name or ref.name, guid)
        hx = _require_int(meta_lines, "HEADX", "click")
        hy = _require_int(meta_lines, "HEADY", "click")
        return {
            "ok": True, "operation": f"click button {button}", "vm_name": ref.name,
            "head_x": hx, "head_y": hy,
            "timings": _ps_timings(timing),
        }
    # No coordinates means 'click at current position' — no positioning leg
    # at all; (0,0) is a real coordinate and takes the positional leg.
    if record is not None:
        # A citation still gets its stale-head refusal even without
        # coordinates (the head compare needs no positional script).
        current = _head_preflight_ps(cfg, prelude, timing)
        _check_cited_head(record, current)
    return _mouse_op(
        cfg, ref, f"click button {button}", prelude,
        "ClickButton", f"@{{ ButtonIndex = {button} }}",
        timing=timing,
    )


def mouse_button(
    cfg: Config, vm_name: str = "", button: int = 1, is_down: bool = False, vm_id: str = "",
) -> dict:
    policy.require_category(cfg, "console_input", f"button {'down' if is_down else 'up'} on '{vm_name}' console")
    _reject_non_int_button(button)
    if button not in (1, 2):
        raise ValueError("button must be 1 (left) or 2 (right)")
    be, connect_ms, ref = _select_backend_and_ref(cfg, vm_name, vm_id)
    if be is not None and ref is not None:
        try:
            with _input_lock(ref):
                _bump_input(ref)
                _r, t = be.mouse_button(ref.id, button, is_down)
        except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
            raise ConsoleError(str(exc)) from None
        return {
            "ok": True, "operation": f"button {button} {'down' if is_down else 'up'}",
            "vm_name": ref.name, "timings": _wmi_timings(connect_ms, t),
        }
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing, guarded=True)
    down = "true" if is_down else "false"
    return _mouse_op(
        cfg, ref, f"button {button} {'down' if is_down else 'up'}",
        prelude,
        "SetButtonState",
        f"@{{ ButtonIndex = {button}; IsDown = ${down} }}",
        ps2_args_literal=f"@{{ ButtonIndex = {button}; ButtonState = ${down} }}",
        timing=timing,
    )


def scroll(cfg: Config, vm_name: str = "", delta: int = 0, vm_id: str = "") -> dict:
    policy.require_category(cfg, "console_input", f"scroll on '{vm_name}' console")
    be, connect_ms, ref = _select_backend_and_ref(cfg, vm_name, vm_id)
    if be is not None and ref is not None:
        try:
            with _input_lock(ref):
                _bump_input(ref)
                _r, t = be.mouse_scroll(ref.id, delta)
        except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
            raise ConsoleError(str(exc)) from None
        return {
            "ok": True, "operation": f"scroll {delta}", "vm_name": ref.name,
            "timings": _wmi_timings(connect_ms, t),
        }
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing, guarded=True)
    delta_int = int(delta)
    ps2_guard = (
        f"if (($mouseDevice -eq 'ps2') -and (({delta_int} -lt -128) -or "
        f"({delta_int} -gt 127))) {{ throw 'PS/2 scroll delta out of signed "
        f"8-bit range (-128..127): {delta_int}' }}\n"
    )
    return _mouse_op(cfg, ref, f"scroll {delta}", prelude,
                     "SetScrollPosition", f"@{{ ScrollPositionDelta = {delta_int} }}",
                     ps2_guard=ps2_guard, timing=timing)


def _mouse_op(
    cfg: Config,
    ref: vmident.VMRef,
    detail: str,
    prelude: str,
    method: str,
    args_literal: str,
    ps2_args_literal: str | None = None,
    ps2_guard: str = "",
    extra: dict | None = None,
    timing: _PsTiming | None = None,
) -> dict:
    """One non-positional mouse op in one process: choose the synthetic mouse
    when the guest supports it (EnabledState != 3), otherwise choose the PS/2
    mouse BEFORE dispatch under the same SystemName filter (AC14). There is no
    post-failure replay: a failed synthetic call does not prove no input was
    delivered. The issue-#126 commit guard never runs here: its only
    non-positional caller (a coordinate-less click) is refused up front
    (PRR-015) — a guarded click requires the positional leg's verifiable point."""
    ps2_args = ps2_args_literal if ps2_args_literal is not None else args_literal
    script = "\n".join([
        prelude,
        _VM_LOOKUP,
        _MOUSE_SYNTHETIC,
        "$mouseStateProp = 'Enabled' + 'State'\n",
        *_mouse_selection_lines(),
        _VMID_EMIT_LINE,
        # Emit the selected device before the method call so a failure or
        # timeout can name it, and mark dispatch only after the pre-dispatch
        # guard succeeded. The ledger bump still runs under the input lock,
        # but only for a call that reached dispatch (or whose outcome timed out).
        # The marker is written straight to stdout and flushed: a dispatch that
        # times out kills the process inside Invoke-CimMethod, and a buffered
        # Write-Output line would be lost with the process's stdout buffer.
        "[Console]::Out.WriteLine('MOUSE_DEVICE=' + $mouseDevice)",
        "[Console]::Out.Flush()",
        "if ($mouseFallbackReason -ne '') { Write-Output ('MOUSE_FALLBACK_REASON=' + $mouseFallbackReason) }",
        ps2_guard.rstrip("\n") if ps2_guard else "",
        "Write-Output 'MOUSE_DISPATCHED=1'",
        "if ($mouseDevice -eq 'ps2') {",
        "    $r = Invoke-CimMethod -InputObject $m -MethodName " + method
        + " -ErrorAction Stop -Arguments " + ps2_args,
        "} else {",
        "    $r = Invoke-CimMethod -InputObject $m -MethodName " + method
        + " -ErrorAction Stop -Arguments " + args_literal,
        "}",
        "if ($r.ReturnValue -ne 0) { throw ('" + method
        + " failed with ReturnValue=' + $r.ReturnValue + ' (device=' + $mouseDevice + ')') }",
        "Write-Output ('RC=' + $r.ReturnValue)",
    ])
    with _input_lock(ref):
        result = _run(cfg, script, timeout_s=90, timing=timing)
        dispatched = result.timed_out or any(
            line.strip() == "MOUSE_DISPATCHED=1"
            for line in (result.stdout or "").splitlines()
        )
        if dispatched:
            _bump_input(ref)
    meta_lines, _payload, _all_values = _meta_lines(result)
    try:
        _check_input_rc(result, f"console mouse {detail}", ref.name)
    except ConsoleError as exc:
        device = meta_lines.get("MOUSE_DEVICE")
        if device in ("synthetic", "ps2") and "device=" not in str(exc):
            raise ConsoleError(f"{exc} (device={device})") from None
        raise
    _validate_vmid_hint(result, ref.name)
    device = meta_lines.get("MOUSE_DEVICE")
    out = {"ok": True, "operation": detail, "vm_name": ref.name}
    if device in ("synthetic", "ps2"):
        out["mouse_device"] = device
        if device == "ps2":
            out["mouse_fallback_reason"] = meta_lines.get("MOUSE_FALLBACK_REASON")
            out["synthetic_return_value"] = None
        else:
            out["mouse_fallback_reason"] = None
            out["synthetic_return_value"] = 0
    if extra:
        out.update(extra)
    if timing is not None:
        out["timings"] = _ps_timings(timing)
    return out


def wait_frame_change(
    cfg: Config,
    vm_name: str = "",
    baseline_hash: str = "",
    width: int = 640,
    height: int = 480,
    timeout_s: int = 60,
    interval_s: int = 2,
    vm_id: str = "",
) -> dict:
    if interval_s < 1:
        raise ValueError("interval_s must be >= 1")
    if timeout_s < 1:
        raise ValueError("timeout_s must be >= 1")
    if not (160 <= width <= 4096 and 160 <= height <= 4096):
        raise ValueError("width/height must be within 160..4096")
    if baseline_hash and not re.fullmatch(r"[0-9a-f]{64}", baseline_hash):
        raise ValueError("baseline_hash must be an empty string or a 64-char hex sha256")
    be, connect_ms, ref_wmi = _select_backend_and_ref(cfg, vm_name, vm_id)
    if be is not None and ref_wmi is not None:
        return _wait_frame_change_wmi(
            be, connect_ms, ref_wmi, baseline_hash, width, height, timeout_s, interval_s
        )
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing)
    # On the WMI transport the deadline is enforced BETWEEN polls (a single
    # in-flight COM capture is not interruptible; the PowerShell transport's
    # child process is killed at timeout_s + 15). See README console-transport.
    script = _folded_wait_frame_script(
        prelude, baseline_hash, width, height, timeout_s, interval_s
    )
    started = time.monotonic()
    # Issue #126 (R3-01): the wait holds the per-VM input lock for the WHOLE
    # wait — the folded one-process poll loop cannot release per poll, and a
    # wait IS a capture run, so registering its result inside the lock keeps
    # the ledger's freshness ordering sound. Inputs to the VM block until the
    # wait returns (documented; a concurrent input raises VMBusy). The lock
    # keys on the hint-derived identity (PRR-002) so a hinted input op
    # excludes against this wait on the same key.
    with _input_lock(_console_lock_ref(vm_name, ref)):
        result = _run(cfg, script, timeout_s=int(timeout_s) + 15, timing=timing)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        _check_rc(result, "console wait_frame_change")
        _validate_vmid_hint(result, vm_name or ref.name)

        stop_reason, polls, last_hash, frame_b64 = "deadline", 0, "", ""
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("STOP="):
                parts = dict(
                    kv.split("=", 1) for kv in line.split(" ") if "=" in kv
                )
                stop_reason = parts.get("STOP", "deadline")
                polls = int(parts.get("POLLS", "0") or 0)
                last_hash = parts.get("HASH", "")
            elif line.startswith("FRAME="):
                frame_b64 = line[len("FRAME="):]

        # Per-poll head provenance (issue #125): the script emits HEAD= on
        # every poll; meta folds repeated keys last-wins, so the surviving
        # value is the PRODUCING poll's head (the stop line follows that
        # poll's emission).
        meta, _payload_line, _all_values = _meta_lines(result)
        head = _parse_head(meta)

        out: dict = {
            "ok": True,
            "vm_name": ref.name,
            "stop_reason": stop_reason,
            "changed": stop_reason == "changed",
            "polls": polls,
            "elapsed_ms": elapsed_ms,
            "width": width,
            "height": height,
            "hash_domain": HASH_DOMAIN,
            "timings": _ps_timings(timing),
        }
        if last_hash:
            out["frame_hash"] = last_hash
            rect = _register_captured_hash(
                last_hash, head, width, height, ref,
                meta.get("VMID", ""))
            if head is not None:
                out["head_resolution"] = {
                    "horizontal": head[0], "vertical": head[1]}
            if rect is not None:
                out["content_rect"] = rect
        if frame_b64:
            raw = base64.b64decode(frame_b64)
            out["image"] = _decode_frame(raw, width, height)
            out["frame_hash"] = _frame_hash(raw)
    return out


def _wait_frame_change_wmi(
    be, connect_ms: float, ref: vmident.VMRef, baseline_hash: str,
    width: int, height: int, timeout_s: int, interval_s: int,
) -> dict:
    """wait_frame_change over the in-process WMI backend: the poll loop runs
    in Python, preserving the PowerShell contract (first-poll-baseline,
    supplied-baseline discrimination, deadline stop, hash round-tripping,
    polls bounded by the derived max_polls, deadline keeps the last hash).
    Issue #125: the head is re-read PER POLL so a returned hash's
    head_resolution/content_rect come from the poll that produced it; issue
    #126 (R3-01): the loop holds the per-VM input lock for the whole wait
    and registers its result inside it."""
    max_polls = math.ceil(timeout_s / interval_s)
    phase_dicts: list[dict] = []
    stop_reason, polls, last_hash = "deadline", 0, ""
    raw: bytes | None = None
    head: tuple[int, int] | None = None
    started = time.monotonic()
    deadline_t = started + timeout_s
    rect: list[int] | None = None
    try:
        with _input_lock(ref):
            baseline = baseline_hash
            while polls < max_polls:
                if time.monotonic() >= deadline_t:
                    stop_reason = "deadline"
                    break
                raw, t = be.capture(ref.id, width, height)
                phase_dicts.append(t)
                head, _t_head = _be_head(be, ref.id)
                polls += 1
                h = _frame_hash(raw)
                last_hash = h
                if not baseline:
                    baseline = h
                if h != baseline:
                    stop_reason = "changed"
                    break
                if polls >= max_polls or time.monotonic() >= deadline_t:
                    stop_reason = "deadline"
                    break
                time.sleep(interval_s)
            if last_hash:
                rect = _register_captured_hash(
                    last_hash, head, width, height, ref, ref.id)
    except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
        raise ConsoleError(str(exc)) from None
    elapsed_ms = int((time.monotonic() - started) * 1000)
    out: dict = {
        "ok": True,
        "vm_name": ref.name,
        "stop_reason": stop_reason,
        "changed": stop_reason == "changed",
        "polls": polls,
        "elapsed_ms": elapsed_ms,
        "width": width,
        "height": height,
        "hash_domain": HASH_DOMAIN,
        "timings": _wmi_timings(connect_ms, *phase_dicts),
    }
    if last_hash:
        out["frame_hash"] = last_hash
        if head is not None:
            out["head_resolution"] = {
                "horizontal": head[0], "vertical": head[1]}
        if rect is not None:
            out["content_rect"] = rect
    if stop_reason == "changed" and raw is not None:
        out["image"] = _decode_frame(raw, width, height)
        out["frame_hash"] = _frame_hash(raw)
    return out


def wait_frame_stable(
    cfg: Config,
    vm_name: str = "",
    stable_ms: int = 1500,
    timeout_s: int = 30,
    interval_ms: int = 250,
    width: int = 640,
    height: int = 480,
    baseline_hash: str = "",
    vm_id: str = "",
) -> dict:
    """Poll the console until the frame has been UNCHANGED for stable_ms (the
    settle wait, issue #27). One PowerShell process for the whole poll loop on
    the PS transport; the in-process WMI backend mirrors the same state
    machine. With baseline_hash, the quiet window starts only at the first
    frame that differs from it, so an input that did nothing reports
    stop_reason="unchanged" instead of "stable"."""
    if stable_ms < 1:
        raise ValueError("stable_ms must be >= 1")
    if interval_ms < 100:
        raise ValueError("interval_ms must be >= 100")
    if timeout_s < 1:
        raise ValueError("timeout_s must be >= 1")
    if stable_ms >= timeout_s * 1000:
        raise ValueError(
            "stable_ms must be less than timeout_s*1000 or the quiet window "
            "can never be observed within the deadline"
        )
    if not (160 <= width <= 4096 and 160 <= height <= 4096):
        raise ValueError("width/height must be within 160..4096")
    if baseline_hash and not re.fullmatch(r"[0-9a-f]{64}", baseline_hash):
        raise ValueError("baseline_hash must be an empty string or a 64-char hex sha256")
    be, connect_ms, ref_wmi = _select_backend_and_ref(cfg, vm_name, vm_id)
    if be is not None and ref_wmi is not None:
        return _wait_frame_stable_wmi(
            be, connect_ms, ref_wmi, baseline_hash, stable_ms,
            width, height, timeout_s, interval_ms,
        )
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing)
    # The host-side deadline mirrors wait_frame_change: the child is killed at
    # timeout_s + 15 (a stuck WMI call cannot hold the call open indefinitely).
    script = _folded_wait_stable_script(
        prelude, baseline_hash, stable_ms, width, height, timeout_s, interval_ms
    )
    started = time.monotonic()
    # Whole-wait lock holding (issue #126 R3-01): see wait_frame_change —
    # including the hint-derived lock key (PRR-002).
    with _input_lock(_console_lock_ref(vm_name, ref)):
        result = _run(cfg, script, timeout_s=int(timeout_s) + 15, timing=timing)
        elapsed_ms = int((time.monotonic() - started) * 1000)
        _check_rc(result, "console wait_frame_stable")
        _validate_vmid_hint(result, vm_name or ref.name)

        stop_reason, polls, last_hash, stable_ms_reported, frame_b64 = (
            "deadline", 0, "", None, "")
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("STOP="):
                parts = dict(
                    kv.split("=", 1) for kv in line.split(" ") if "=" in kv
                )
                stop_reason = parts.get("STOP", "deadline")
                polls = int(parts.get("POLLS", "0") or 0)
                last_hash = parts.get("HASH", "")
                stable_ms_reported = parts.get("STABLE_MS")
            elif line.startswith("FRAME="):
                frame_b64 = line[len("FRAME="):]

        meta, _payload_line2, _all_values = _meta_lines(result)
        head = _parse_head(meta)

        out: dict = {
            "ok": True,
            "vm_name": ref.name,
            "stop_reason": stop_reason,
            "stable": stop_reason == "stable",
            "polls": polls,
            "elapsed_ms": elapsed_ms,
            "width": width,
            "height": height,
            "hash_domain": HASH_DOMAIN,
            "timings": _ps_timings(timing),
        }
        if stable_ms_reported is not None:
            out["stable_ms_measured"] = int(stable_ms_reported)
        if last_hash:
            out["frame_hash"] = last_hash
            rect = _register_captured_hash(
                last_hash, head, width, height, ref,
                meta.get("VMID", ""))
            if head is not None:
                out["head_resolution"] = {
                    "horizontal": head[0], "vertical": head[1]}
            if rect is not None:
                out["content_rect"] = rect
        if frame_b64:
            raw = base64.b64decode(frame_b64)
            out["image"] = _decode_frame(raw, width, height)
            out["frame_hash"] = _frame_hash(raw)
    return out


def _wait_frame_stable_wmi(
    be, connect_ms: float, ref: vmident.VMRef, baseline_hash: str,
    stable_ms: int, width: int, height: int, timeout_s: int, interval_ms: int,
) -> dict:
    """wait_frame_stable over the in-process WMI backend: the same transition
    table as the PowerShell transport (first-poll window start, supplied
    baseline moves the window start to the first differing frame, quiet window
    >= stable_ms -> stable, unchanged only with a never-differed baseline).
    Issue #125: per-poll head read; issue #126 (R3-01): whole-wait input-lock
    holding with the registration inside it."""
    max_polls = math.ceil(timeout_s * 1000 / interval_ms)
    phase_dicts: list[dict] = []
    stop_reason, polls = "deadline", 0
    last_hash: str | None = None
    # With a supplied baseline the reference STARTS there (the quiet window
    # may not begin while frames still match it); without one, the first
    # frame seeds it (first-poll-is-baseline) — the same init the PS template
    # performs through $refHash = '<baseline>'.
    ref_hash: str | None = baseline_hash or None
    last_change: float | None = None
    move_seen = False
    raw: bytes | None = None
    head: tuple[int, int] | None = None
    started = time.monotonic()
    deadline_t = started + timeout_s
    # "unchanged" means "frames were observed and none moved away from the
    # baseline": a zero-poll deadline is a deadline, never unchanged.
    def _terminal() -> str:
        if baseline_hash and polls > 0 and not move_seen:
            return "unchanged"
        return "deadline"

    rect: list[int] | None = None
    try:
        with _input_lock(ref):
            while polls < max_polls:
                if time.monotonic() >= deadline_t:
                    stop_reason = _terminal()
                    break
                raw, t = be.capture(ref.id, width, height)
                phase_dicts.append(t)
                head, _t_head = _be_head(be, ref.id)
                polls += 1
                now = time.monotonic()
                h = _frame_hash(raw)
                last_hash = h
                if h != ref_hash:
                    ref_hash = h
                    last_change = now
                    move_seen = True
                if last_change is not None and (now - last_change) * 1000 >= stable_ms:
                    stop_reason = "stable"
                    break
                if polls >= max_polls or time.monotonic() >= deadline_t:
                    stop_reason = _terminal()
                    break
                time.sleep(interval_ms / 1000)
            if last_hash:
                rect = _register_captured_hash(
                    str(last_hash), head, width, height, ref, ref.id)
    except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
        raise ConsoleError(str(exc)) from None
    elapsed_ms = int((time.monotonic() - started) * 1000)
    out: dict = {
        "ok": True,
        "vm_name": ref.name,
        "stop_reason": stop_reason,
        "stable": stop_reason == "stable",
        "polls": polls,
        "elapsed_ms": elapsed_ms,
        "width": width,
        "height": height,
        "hash_domain": HASH_DOMAIN,
        "timings": _wmi_timings(connect_ms, *phase_dicts),
    }
    if last_hash:
        out["frame_hash"] = last_hash
        if head is not None:
            out["head_resolution"] = {
                "horizontal": head[0], "vertical": head[1]}
        if rect is not None:
            out["content_rect"] = rect
    if stop_reason == "stable" and last_change is not None:
        out["stable_ms_measured"] = int((time.monotonic() - last_change) * 1000)
        if raw is not None:
            out["image"] = _decode_frame(raw, width, height)
            out["frame_hash"] = _frame_hash(raw)
    return out


def capture_sequence(
    cfg: Config, vm_name: str = "", count: int = 3, interval_s: int = 2,
    width: int = 640, height: int = 480, vm_id: str = "",
) -> dict:
    if not (1 <= count <= 10):
        raise ValueError("count must be 1..10")
    if interval_s < 1:
        raise ValueError("interval_s must be >= 1")
    if not (160 <= width <= 4096 and 160 <= height <= 4096):
        raise ValueError("width/height must be within 160..4096")
    be, connect_ms, ref_wmi = _select_backend_and_ref(cfg, vm_name, vm_id)
    if be is not None and ref_wmi is not None:
        return _capture_sequence_wmi(be, connect_ms, ref_wmi, count, interval_s, width, height)
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing)
    frames: list[dict] = []
    images: list = []
    prev_raw: bytes | None = None
    seq_guid: str | None = None
    seq_pin_frame = 0
    started = time.monotonic()
    for i in range(count):
        # Each frame is its own self-contained process (the prelude resolves the
        # VM), so there is no separate GUID process — at most one per frame.
        raw, meta = _capture_raw_with_meta(
            cfg, prelude, width, height, timing, ctx="console capture_sequence")
        # Identity pin (issue #82): a frame that reports a GUID joins the
        # sequence only under the first attributed frame's identity. A frame
        # with no VMID= line stays unattributed and never clears the pin.
        guid: str | None = None
        if "VMID" in meta:
            guid = _parse_guid(meta, ref.name)
            note_name_guid_hint(ref.name, guid)
            if seq_guid is None:
                seq_guid = guid
                seq_pin_frame = i
            elif guid != seq_guid:
                raise ConsoleError(
                    f"capture_sequence spanned two VM identities: frame "
                    f"{seq_pin_frame} resolved {seq_guid} but frame {i} "
                    f"resolved {guid}"
                )
        h = _frame_hash(raw)
        changed_bytes = _changed_pixel_bytes(prev_raw, raw)
        # Per-frame head provenance (issue #125): the folded capture script
        # emits HEAD= per frame; content_rect joins the frame entry when the
        # head is known (absent otherwise) and the hash auto-registers for
        # citation at that frame's own head/rect.
        head = _parse_head(meta)
        rect = _content_rect(width, height, head)
        frame_entry: dict = {
            "index": i,
            "vm_id": guid,
            "frame_hash": h,
            "changed_bytes_vs_previous": changed_bytes,
            "captured_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        }
        if head is not None:
            frame_entry["head_resolution"] = {
                "horizontal": head[0], "vertical": head[1]}
        if rect is not None:
            frame_entry["content_rect"] = rect
        frames.append(frame_entry)
        register_capture(
            h,
            head_resolution=head,
            content_rect=rect,
            vm_name=ref.name,
            vm_id=guid or "",
            frame_size=(width, height),
            shaped=False,
        )
        if i == 0 or i == count - 1:
            images.append(_decode_frame(raw, width, height))
        prev_raw = raw
        if i < count - 1:
            time.sleep(interval_s)
    return {
        "ok": True,
        "vm_name": ref.name,
        "frames": frames,
        "images": images,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "width": width,
        "height": height,
        "timings": _ps_timings(timing),
    }


def _capture_sequence_wmi(
    be, connect_ms: float, ref: vmident.VMRef, count: int, interval_s: int,
    width: int, height: int,
) -> dict:
    """capture_sequence over the in-process WMI backend, preserving the
    per-frame bookkeeping contract (exact changed-byte counts over
    equal-length pixel slices, first-and-last-only images). Issue #125: the
    head is read PER FRAME (the content_rect of each frame reflects the head
    that frame was captured against) and each hash auto-registers."""
    frames: list[dict] = []
    images: list = []
    prev_raw: bytes | None = None
    phase_dicts: list[dict] = []
    started = time.monotonic()
    try:
        for i in range(count):
            raw, t = be.capture(ref.id, width, height)
            phase_dicts.append(t)
            head, _t_head = _be_head(be, ref.id)
            h = _frame_hash(raw)
            changed_bytes = _changed_pixel_bytes(prev_raw, raw)
            rect = _content_rect(width, height, head)
            frame_entry = {
                "index": i,
                "vm_id": ref.id,
                "frame_hash": h,
                "changed_bytes_vs_previous": changed_bytes,
                "captured_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            }
            if head is not None:
                frame_entry["head_resolution"] = {
                    "horizontal": head[0], "vertical": head[1]}
            if rect is not None:
                frame_entry["content_rect"] = rect
            frames.append(frame_entry)
            register_capture(
                h,
                head_resolution=head,
                content_rect=rect,
                vm_name=ref.name,
                vm_id=ref.id,
                frame_size=(width, height),
                shaped=False,
            )
            if i == 0 or i == count - 1:
                images.append(_decode_frame(raw, width, height))
            prev_raw = raw
            if i < count - 1:
                time.sleep(interval_s)
    except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
        raise ConsoleError(str(exc)) from None
    return {
        "ok": True,
        "vm_name": ref.name,
        "frames": frames,
        "images": images,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "width": width,
        "height": height,
        "timings": _wmi_timings(connect_ms, *phase_dicts),
    }


# ---------------------------------------------------------------------------
# batched console action sequences (issue #28)
#
# One call = one validated plan = one lock acquisition = one PowerShell
# process (after GUID resolution). Steps validate host-side BEFORE anything
# spawns; preconditions (frame hash / boot epoch) evaluate INSIDE the locked
# region and exit the script before the first input on a mismatch; text rides
# stdin base64 exactly like type_text; the per-VM console WRITE key is held
# for the whole plan, so raw input from any agent cannot interleave (the
# actor is the lock itself — internal step execution never re-acquires).
# ---------------------------------------------------------------------------

_MAX_SEQUENCE_STEPS = 50

# Uncertain-dispatch records (issue #28 AC-28.15): a timed-out leg leaves
# "did the guest get the input?" unknowable, so the outcome is recorded once
# under the caller's request correlation key and a retry with the same key
# returns the recorded result instead of re-driving the guest. Process-local
# by design — a NEW process cannot know the guest state either, and the
# bounded map keeps a churning key space from growing without limit.
_UNKNOWN_RESULTS: dict[str, dict] = {}
_UNKNOWN_LOCK = threading.Lock()
_UNKNOWN_CAP = 256


def _record_unknown(request_key: str, result: dict) -> None:
    with _UNKNOWN_LOCK:
        _UNKNOWN_RESULTS.pop(request_key, None)
        _UNKNOWN_RESULTS[request_key] = result
        while len(_UNKNOWN_RESULTS) > _UNKNOWN_CAP:
            _UNKNOWN_RESULTS.pop(next(iter(_UNKNOWN_RESULTS)))


def _lookup_unknown(request_key: str) -> dict | None:
    with _UNKNOWN_LOCK:
        recorded = _UNKNOWN_RESULTS.get(request_key)
        return dict(recorded) if recorded is not None else None


def _step_fail(index: int, detail: str) -> ValueError:
    return ValueError(f"step {index}: {detail}")


def _validate_sequence_steps(
    steps: list[dict], call_timeout_s: int,
) -> list[dict]:
    """Normalize + validate the whole plan before anything spawns (frozen
    contract: every rejection names `step <i>`, the count cap names `steps`,
    and wait budgets are capped by the call timeout). Encoding mirrors the
    single-step tools so the semantics cannot drift."""
    if not isinstance(steps, list) or not steps:
        raise ValueError("steps must be a non-empty list of at most 50 step dicts")
    if len(steps) > _MAX_SEQUENCE_STEPS:
        raise ValueError(
            f"steps is limited to {_MAX_SEQUENCE_STEPS} per sequence; got {len(steps)}")
    plan: list[dict] = []
    wait_budget_total = 0
    for i, step in enumerate(steps):
        if not isinstance(step, dict):
            raise _step_fail(i, "every step must be a dict")
        action = step.get("action")
        try:
            # Issue #140 (A1, PRR-005 fail-closed): the receipt key is
            # refused ON PRESENCE for EVERY step dict, before any action
            # dispatch — a silently dropped safety parameter is exactly the
            # NEW-14 family this check exists to close (the published
            # contract has always claimed every step; the first version
            # scoped it to click steps only). The sequence guard stays
            # frame-hash-only: its precondition model compares
            # expect_frame_hash to the cited hash, which a state-read
            # receipt has no hash to feed.
            if "verified_state_receipt" in step:
                raise ValueError(
                    "verified_state_receipt is not supported "
                    "on sequence steps (the sequence guard is frame-hash-"
                    "only, and only on its guarded click step; receipt-"
                    "verified commits go through hyperv_console_click)")
            if action == "press_key":
                key = step.get("key")
                if not isinstance(key, str) or not key:
                    raise ValueError("key is required")
                modifiers = step.get("modifiers") or []
                if not isinstance(modifiers, list) or not all(
                        isinstance(m, str) for m in modifiers):
                    raise ValueError("modifiers must be a list of strings")
                if modifiers:
                    held = [m for m in modifiers if m.strip().lower() in _COMBO_MODIFIERS]
                    tapped = [key] + [m for m in modifiers if m not in held]
                    codes = _combo_codes(held, tapped)
                else:
                    codes = _scancodes_for_key(key)
                plan.append({"action": "codes", "codes": codes})
            elif action == "key_combo":
                keys = step.get("keys")
                if not isinstance(keys, list) or not keys or not all(
                        isinstance(k, str) for k in keys):
                    raise ValueError("keys must be a non-empty list of strings")
                plan.append({"action": "codes", "codes": _scancodes_for_combo(keys)})
            elif action == "type_text":
                text = step.get("text")
                if not isinstance(text, str) or not text:
                    raise ValueError("text is required")
                if any(ord(c) > 127 for c in text):
                    raise ValueError("text must be ASCII")
                plan.append({"action": "text", "text": text})
            elif action == "type_scancodes":
                raw_codes = step.get("scancodes")
                if not isinstance(raw_codes, list) or not raw_codes:
                    raise ValueError("scancodes list is required")
                for code in raw_codes:
                    if type(code) is not int or not (0 <= code <= 255):
                        raise ValueError(
                            f"scancodes must be integers 0..255; got {code!r}")
                plan.append({"action": "codes", "codes": list(raw_codes)})
            elif action == "mouse_move":
                x, y = step.get("x"), step.get("y")
                if x is None or y is None:
                    raise ValueError("x and y are required")
                # Issue #83: type guards BEFORE the int() coercions below (a
                # string or bool coordinate must be a step-indexed ValueError,
                # never an interpolated script literal or a coerced 1/0).
                _reject_non_int(x, "x")
                _reject_non_int(y, "y")
                _reject_non_int(step.get("frame_width", 0), "frame_width")
                _reject_non_int(step.get("frame_height", 0), "frame_height")
                fw = int(step.get("frame_width") or 0)
                fh = int(step.get("frame_height") or 0)
                if (fw or fh) and (fw <= 0 or fh <= 0):
                    raise ValueError("frame_width/frame_height must be positive when given")
                plan.append({"action": "mouse_positional", "x": int(x), "y": int(y),
                             "fw": fw, "fh": fh, "click": False, "button": 1})
            elif action == "click":
                # (PRR-005: the verified_state_receipt presence refusal was
                # hoisted above the action dispatch so it covers EVERY step
                # kind, matching the published contract; see the loop head.)
                # NEW-14/PRR-003: the guard keys ride untyped list[dict]
                # steps (pydantic covers only the envelope), so a truthy
                # non-bool commit_guard must be a step-indexed refusal — a
                # string "false" would otherwise silently ENABLE the guard.
                raw_guard = step.get("commit_guard", False)
                if not isinstance(raw_guard, bool):
                    raise ValueError(
                        f"commit_guard must be a boolean; got "
                        f"{type(raw_guard).__name__} ({raw_guard!r})")
                x, y = step.get("x"), step.get("y")
                if x is None or y is None:
                    if x is not None or y is not None:
                        raise ValueError("x and y must be given together")
                    if raw_guard or step.get("verified_frame_hash"):
                        # Review round 2, Finding 2: a click-at-current-
                        # position has no point to band-check or map through
                        # the cited pixel domain, so the guard is NOT
                        # supported there — fail CLOSED (a silently dropped
                        # opt-in safety parameter is worse than a rejection).
                        raise ValueError(
                            "commit_guard/verified_frame_hash are "
                            "not supported on a click step without x/y "
                            "coordinates (click-at-current-position has no "
                            "point to verify); give x/y or drop the guard")
                    _reject_non_int_button(step.get("button", 1))
                    button = step.get("button", 1)
                    if button not in (1, 2):
                        raise ValueError("button must be 1 (left) or 2 (right)")
                    plan.append({"action": "mouse_click_here", "button": button})
                else:
                    _reject_non_int_button(step.get("button", 1))
                    button = step.get("button", 1)
                    if button not in (1, 2):
                        raise ValueError("button must be 1 (left) or 2 (right)")
                    _reject_non_int(x, "x")
                    _reject_non_int(y, "y")
                    _reject_non_int(step.get("frame_width", 0), "frame_width")
                    _reject_non_int(step.get("frame_height", 0), "frame_height")
                    fw = int(step.get("frame_width") or 0)
                    fh = int(step.get("frame_height") or 0)
                    if (fw or fh) and (fw <= 0 or fh <= 0):
                        raise ValueError(
                            "frame_width/frame_height must be positive when given")
                    # Issue #126 (F3b): an opt-in commit guard on a click step.
                    # The guarded click must be the FIRST EXECUTED step with NO
                    # wait steps preceding it — a wait observes without input,
                    # so the frame can change during it and a verification
                    # taken before the wait proves nothing at dispatch.
                    guard = raw_guard
                    vhash = str(step.get("verified_frame_hash", "") or "")
                    if not guard and vhash:
                        raise ValueError(
                            "verified_frame_hash requires commit_guard")
                    if guard:
                        if not re.fullmatch(r"[0-9a-f]{64}", vhash):
                            raise ValueError(
                                "commit_guard requires a 64-char hex "
                                "verified_frame_hash")
                        if i != 0:
                            raise ValueError(
                                "a guarded click must be the first executed "
                                "step, with no (wait) steps preceding it")
                    plan.append({"action": "mouse_positional", "x": int(x), "y": int(y),
                                 "fw": fw, "fh": fh, "click": True, "button": button,
                                 "commit_guard": guard,
                                 "verified_frame_hash": vhash if guard else ""})
            elif action == "mouse_button":
                _reject_non_int_button(step.get("button", 1))
                button = step.get("button", 1)
                if button not in (1, 2):
                    raise ValueError("button must be 1 (left) or 2 (right)")
                # NEW-14: same strict-bool rule as commit_guard — is_down
                # rides an untyped dict step, and a truthy string must not
                # coerce into a button press.
                raw_down = step.get("is_down", False)
                if not isinstance(raw_down, bool):
                    raise ValueError(
                        f"is_down must be a boolean; got "
                        f"{type(raw_down).__name__} ({raw_down!r})")
                plan.append({"action": "button", "button": button,
                             "is_down": raw_down})
            elif action == "scroll":
                if "delta" not in step:
                    raise ValueError("delta is required")
                plan.append({"action": "scroll", "delta": int(step["delta"])})
            elif action == "wait_frame_stable":
                # PRR-005: the summed wait budgets must fit the call deadline —
                # a plan whose worst case exceeds it deterministically dies
                # mid-plan into the non-replayable UNKNOWN class.
                if wait_budget_total + min(step.get("timeout_s", call_timeout_s) or 0,
                                           call_timeout_s) > call_timeout_s:
                    raise ValueError(
                        f"wait budgets total more than the call timeout_s="
                        f"{call_timeout_s}; raise timeout_s or shorten the waits")
                wait_budget_total += min(step.get("timeout_s", call_timeout_s) or 0,
                                         call_timeout_s)
                stable_ms = step.get("stable_ms")
                if type(stable_ms) is not int or stable_ms < 1:
                    raise ValueError("stable_ms must be a positive integer")
                timeout = step.get("timeout_s", call_timeout_s)
                if type(timeout) is not int or timeout < 1:
                    raise ValueError("timeout_s must be a positive integer")
                capped = min(timeout, call_timeout_s)
                if stable_ms >= capped * 1000:
                    raise ValueError(
                        "stable_ms must be less than the capped wait timeout or the "
                        "quiet window can never be observed")
                interval_ms = step.get("interval_ms", 250)
                if type(interval_ms) is not int or interval_ms < 1:
                    raise ValueError("interval_ms must be a positive integer")
                baseline = step.get("baseline_hash", "")
                if baseline and not re.fullmatch(r"[0-9a-f]{64}", baseline):
                    raise ValueError("baseline_hash must be empty or 64-char hex sha256")
                plan.append({"action": "wait_stable", "stable_ms": stable_ms,
                             "timeout_s": capped, "interval_ms": interval_ms,
                             "baseline": baseline})
            else:
                raise ValueError(f"unknown action {action!r}")
        except ValueError as exc:
            raise _step_fail(i, str(exc)) from None
        except (TypeError, KeyError, AttributeError) as exc:
            raise _step_fail(i, f"invalid step fields: {exc}") from None
    return plan


def _sequence_step_block(
    index: int, step: dict, read_expr: str, seq_width: int, seq_height: int,
    compact_codes: bool = False,
) -> list[str]:
    """One unrolled step block: guarded by $seqFailed (stop-on-failure; later
    steps report SKIPPED, never silently dropped), body in try/catch, result
    on one STEP= stdout line (ERR rides base64 so CLIXML cannot mangle it).

    compact_codes (issue #81): a codes step whose literal array would push the
    ONE composed sequence command over the argv budget encodes the same bytes
    as a base64 seed decoded in-script — every other semantic of the step
    (guarding, try/catch, STEP= reporting, delivery order and content) is
    identical, and the delivered bytes are exactly the literal's."""
    body: list[str]
    if step["action"] == "codes":
        if compact_codes:
            # Codes are validated 0..255, so the array IS a byte string: the
            # base64 seed is ~1.34 chars per code against the literal's ~4,
            # which is what pulls an oversized step back under the budget.
            seed_b64 = base64.b64encode(bytes(step["codes"])).decode("ascii")
            body = [
                "        $__scB64 = '" + seed_b64 + "'",
                "        $__sc = [byte[]][Convert]::FromBase64String($__scB64)",
                "        $r = Invoke-CimMethod -InputObject $kb -MethodName TypeScancodes "
                "-ErrorAction Stop -Arguments @{ ScanCodes = $__sc }",
                "        if ($r.ReturnValue -ne 0) { throw ('TypeScancodes failed with "
                "ReturnValue=' + $r.ReturnValue) }",
            ]
        else:
            body = [
                "        $r = Invoke-CimMethod -InputObject $kb -MethodName TypeScancodes "
                "-ErrorAction Stop -Arguments @{ ScanCodes = [byte[]]@("
                + ",".join(str(c) for c in step["codes"]) + ") }",
                "        if ($r.ReturnValue -ne 0) { throw ('TypeScancodes failed with "
                "ReturnValue=' + $r.ReturnValue) }",
            ]
    elif step["action"] == "text":
        body = [
            "        $text = [System.Text.Encoding]::UTF8.GetString("
            "[Convert]::FromBase64String(" + read_expr + "))",
            "        $r = Invoke-CimMethod -InputObject $kb -MethodName TypeText "
            "-ErrorAction Stop -Arguments @{ AsciiText = $text }",
            "        if ($r.ReturnValue -ne 0) { throw ('TypeText failed with "
            "ReturnValue=' + $r.ReturnValue) }",
        ]
    elif step["action"] == "mouse_positional":
        # Issue #125: the sequence-step mapper is independent of the
        # single-op template above, so it carries its OWN copy of the
        # rect-relative arithmetic + band refusal — emitted ONLY when the
        # step carries a cited content_rect, so an unguarded plan's script
        # stays byte-identical to the pre-#125 shape (issue #81's
        # command-line budget gate measures exact script length). PRR-028:
        # a step carrying a cited head_resolution ALSO compares it against
        # the live head in-script, BEFORE SetAbsolutePosition — pixels
        # unchanged across a head change must not map stale geometry.
        rect = step.get("content_rect")
        cited_head = step.get("cited_head")
        head_compare: list[str] = []
        if cited_head is not None:
            head_compare = [
                "        if (($hw -ne " + str(int(cited_head[0])) + ") -or ($hv -ne "
                + str(int(cited_head[1])) + ")) { throw 'stale frame: the "
                "cited capture was taken at head " + str(int(cited_head[0])) + "x"
                + str(int(cited_head[1])) + " but the current head is ' + $hw "
                "+ ' x ' + $hv }",
            ]
        if rect is not None:
            body = [
                "        $x = " + str(step["x"]),
                "        $y = " + str(step["y"]),
                "        $fw = " + str(step["fw"]),
                "        $fh = " + str(step["fh"]),
                "        if ((-not $vh) -or (-not $vh.CurrentHorizontalResolution) "
                "-or (-not $vh.CurrentVerticalResolution)) { throw 'display head resolution "
                "unavailable for positional mouse input' }",
                "        $hw = $vh.CurrentHorizontalResolution",
                "        $hv = $vh.CurrentVerticalResolution",
                *head_compare,
                "        $bandl = " + str(int(rect[0])),
                "        $bandt = " + str(int(rect[1])),
                "        $bandr = " + str(int(rect[2])),
                "        $bandb = " + str(int(rect[3])),
                "        if ((($x -ge 0) -and ($y -ge 0) -and (($fw -eq 0) -or "
                "($x -lt $fw)) -and (($fh -eq 0) -or ($y -lt $fh))) -and ((($x -lt "
                "$bandl) -or ($x -ge $bandr) -or ($y -lt $bandt) -or ($y -ge "
                "$bandb)))) { throw 'letterbox band point refused: frame "
                "coordinates inside the letterbox bands have no head-space meaning' }",
                "        $hx = [math]::Round(($x - $bandl) * $hw / ($bandr - $bandl))",
                "        $hy = [math]::Round(($y - $bandt) * $hv / ($bandb - $bandt))",
                "        $hx = [math]::Max(0, [math]::Min($hx, $hw - 1))",
                "        $hy = [math]::Max(0, [math]::Min($hy, $hv - 1))",
                "        $r0 = Invoke-CimMethod -InputObject $mousePos -MethodName SetAbsolutePosition "
                "-ErrorAction Stop -Arguments @{ HorizontalPosition = $hx; VerticalPosition = $hy }",
                "        if ($r0.ReturnValue -ne 0) { throw ('SetAbsolutePosition failed with "
                "ReturnValue=' + $r0.ReturnValue) }",
            ]
        else:
            body = [
                "        $x = " + str(step["x"]),
                "        $y = " + str(step["y"]),
                "        $fw = " + str(step["fw"]),
                "        $fh = " + str(step["fh"]),
                "        if ((-not $vh) -or (-not $vh.CurrentHorizontalResolution) "
                "-or (-not $vh.CurrentVerticalResolution)) { throw 'display head resolution "
                "unavailable for positional mouse input' }",
                "        $hw = $vh.CurrentHorizontalResolution",
                "        $hv = $vh.CurrentVerticalResolution",
                *head_compare,
                "        if ($fw -and $fh) {",
                "            $hx = [math]::Round($x * $hw / $fw)",
                "            $hy = [math]::Round($y * $hv / $fh)",
                "        } else { $hx = $x; $hy = $y }",
                "        $hx = [math]::Max(0, [math]::Min($hx, $hw - 1))",
                "        $hy = [math]::Max(0, [math]::Min($hy, $hv - 1))",
                "        $r0 = Invoke-CimMethod -InputObject $mousePos -MethodName SetAbsolutePosition "
                "-ErrorAction Stop -Arguments @{ HorizontalPosition = $hx; VerticalPosition = $hy }",
                "        if ($r0.ReturnValue -ne 0) { throw ('SetAbsolutePosition failed with "
                "ReturnValue=' + $r0.ReturnValue) }",
            ]
        if step["click"]:
            body += [
                "        $r = Invoke-CimMethod -InputObject $mousePos -MethodName ClickButton "
                "-ErrorAction Stop -Arguments @{ ButtonIndex = " + str(step["button"]) + " }",
                "        if ($r.ReturnValue -ne 0) { throw ('ClickButton failed with "
                "ReturnValue=' + $r.ReturnValue) }",
            ]
    elif step["action"] == "mouse_click_here":
        body = [
            "        $r = Invoke-CimMethod -InputObject $m -MethodName ClickButton "
            "-ErrorAction Stop -Arguments @{ ButtonIndex = " + str(step["button"]) + " }",
            "        if ($r.ReturnValue -ne 0) { throw ('ClickButton failed with "
            "ReturnValue=' + $r.ReturnValue) }",
        ]
    elif step["action"] == "button":
        button = str(step["button"])
        down = "true" if step["is_down"] else "false"
        body = [
            "        $a = @{ ButtonIndex = " + button + "; IsDown = $" + down + " }",
            "        if ($md -eq 'ps2') { $a = @{ ButtonIndex = " + button
            + "; ButtonState = $" + down + " } }",
            "        $r = Invoke-CimMethod -InputObject $m -MethodName SetButtonState "
            "-ErrorAction Stop -Arguments $a",
            "        if ($r.ReturnValue -ne 0) { throw ('SetButtonState failed with "
            "ReturnValue=' + $r.ReturnValue) }",
        ]
    elif step["action"] == "scroll":
        delta_int = int(step["delta"])
        body = [
            "        if (($md -eq 'ps2') -and ((" + str(delta_int) + " -lt -128) -or ("
            + str(delta_int) + " -gt 127))) { throw 'PS/2 scroll delta out of signed 8-bit "
            "range (-128..127): " + str(delta_int) + "' }",
            "        $r = Invoke-CimMethod -InputObject $m -MethodName SetScrollPosition "
            "-ErrorAction Stop -Arguments @{ ScrollPositionDelta = "
            + str(delta_int) + " }",
            "        if ($r.ReturnValue -ne 0) { throw ('SetScrollPosition failed with "
            "ReturnValue=' + $r.ReturnValue) }",
        ]
    else:  # wait_stable
        max_polls = math.ceil(step["timeout_s"] * 1000 / step["interval_ms"])
        body = [
            "        $deadline = (Get-Date).AddSeconds(" + str(step["timeout_s"]) + ")",
            "        $polls = 0",
            "        $baseline = " + pswindows.ps_quote(step["baseline"]),
            "        $refHash = " + pswindows.ps_quote(step["baseline"]),
            "        $lastHash = ''",
            "        $lastChange = $null",
            "        $moveSeen = $false",
            "        $sha = New-Object Security.Cryptography.SHA256Managed",
            "        $waitStop = $null",
            "        while ($polls -lt " + str(max_polls) + ") {",
            "            if ((Get-Date) -ge $deadline) {",
            "                if (($baseline -ne '') -and ($polls -gt 0) -and (-not $moveSeen)) "
            "{ $waitStop = 'unchanged' } else { $waitStop = 'deadline' }",
            "                break",
            "            }",
            "            $wr = Invoke-CimMethod -InputObject $svc -MethodName "
            "GetVirtualSystemThumbnailImage -ErrorAction Stop -Arguments @{",
            "                TargetSystem = $vm",
            "                WidthPixels  = " + str(seq_width),
            "                HeightPixels = " + str(seq_height),
            "            }",
            "            if ($wr.ReturnValue -ne 0) { throw "
            "('GetVirtualSystemThumbnailImage failed with ReturnValue=' + $wr.ReturnValue) }",
            "            $polls++",
            "            $pxLen = 0; if ($wr.ImageData -ne $null) "
            "{ $pxLen = $wr.ImageData.Length }",
            "            $pxWant = 4 + (" + str(seq_width) + " * " + str(seq_height) + " * 2)",
            "            if ($pxLen -ne $pxWant) { throw ('thumbnail payload length "
            "mismatch: got ' + $pxLen + ' bytes, expected ' + $pxWant) }",
            "            $hash = ([System.BitConverter]::ToString("
            "$sha.ComputeHash($wr.ImageData, 4, $wr.ImageData.Length - 4)) "
            "-replace '-','').ToLowerInvariant()",
            "            $lastHash = $hash",
            "            $now = Get-Date",
            "            if ($refHash -eq '') { $refHash = $hash; $lastChange = $now }",
            "            elseif ($hash -ne $refHash) { $refHash = $hash; "
            "$lastChange = $now; $moveSeen = $true }",
            "            if (($null -ne $lastChange) -and ((($now) - ($lastChange))"
            ".TotalMilliseconds -ge " + str(step["stable_ms"]) + ")) "
            "{ $waitStop = 'stable'; break }",
            "            if ($polls -ge " + str(max_polls) + " -or (Get-Date) -ge $deadline) {",
            "                if (($baseline -ne '') -and ($polls -gt 0) -and (-not $moveSeen)) "
            "{ $waitStop = 'unchanged' } else { $waitStop = 'deadline' }",
            "                break",
            "            }",
            "            Start-Sleep -Milliseconds " + str(step["interval_ms"]),
            "        }",
            "        if (-not $waitStop) { $waitStop = 'deadline' }",
            "        Write-Output ('STEP=" + str(index) + " OK=1 STOP=' + $waitStop "
            "+ ' HASH=' + $lastHash)",
        ]
    lines = ["    if (-not $seqFailed) {", "      try {"]
    if step["action"] != "wait_stable":
        lines += body + [f"        Write-Output ('STEP={index} OK=1')"]
    else:
        lines += body
    lines += [
        "      } catch {",
        "        $seqFailed = $true",
        f"        Write-Output ('STEP={index} OK=0 ERR=' + [Convert]::ToBase64String("
        "[Text.Encoding]::UTF8.GetBytes($_.Exception.Message)))",
        "      }",
        f"    }} else {{ Write-Output ('STEP={index} SKIPPED=1') }}",
    ]
    return lines


def _spawned_cmdline_chars(script: str) -> int:
    """The exact command-line length pswindows.run_ps spawns for this script:
    argv is [_ps_path, "-NonInteractive", "-NoProfile", "-EncodedCommand",
    encode_command(_PS_PIN + script)] joined by single spaces — the same
    composition the D-18 pack measures. Priced with the transport's own PIN
    and encoder so the measure cannot drift from what actually spawns.
    Measurement only: nothing is spawned, and an uninitialised transport
    (no _ps_path) answers 0 because run_ps then refuses before composing any
    command line at all."""
    if pswindows._ps_path is None:
        return 0
    return len(
        pswindows._ps_path + " -NonInteractive -NoProfile -EncodedCommand "
        + pswindows.encode_command(pswindows._PS_PIN + script)
    )


def _reject_oversized_sequence_plan(cfg, script: str, plan: list[dict]) -> None:
    """Fail-closed sequence size gate (issue #81 fix round, implementation
    review finding): the compaction loop in _sequence_script can only shrink
    CODES steps, so a schema-allowed plan can still compose past the
    _CMDLINE_CHAR_LIMIT (32766-character) CreateProcess command-line budget
    through terms
    compaction cannot touch — 50 unrolled step blocks (measured: 50x512-char
    text steps compose a 34028-char script, a 91125-char command line) or ONE
    codes step whose compact base64 seed alone busts the budget (measured:
    20000 codes -> 26668-char seed, 78333-char command line). Such plans used
    to fall through and die at spawn with WinError 206; they are refused HERE
    instead — before the console lock and before the SEQUENCE command spawns.
    (A by-id plan may already have spent one resolver spawn in the prelude;
    the oversized sequence command line itself is never composed into a spawn.)

    The measure is the EXACT spawned command line: the script is composed
    through the real pswindows.compose_remote (pure string work — identity in
    local mode, the true WS-Man wrapper with every text payload line priced
    in remote mode) and then priced as run_ps prices argv. A single compact
    step that cannot fit is the degenerate case — the plan carrying it
    measures over budget here too — so one gate closes both shapes. Plans
    that fit pass untouched: the gate only rejects, it never rewrites
    (ordinary plans stay byte-identical)."""
    text_steps = [s for s in plan if s["action"] == "text"]
    composed, _stdin = pswindows.compose_remote(
        cfg, script,
        payload_lines=len(text_steps),
        stdin_b64="\n".join(pswindows.utf8_b64(s["text"]) for s in text_steps)
        or None,
    )
    cmdline = _spawned_cmdline_chars(composed)
    if cmdline > _CMDLINE_CHAR_LIMIT:
        n_steps = len(plan)
        raise ConsoleError(
            f"sequence plan composes a {len(script)}-char PowerShell script "
            f"(a {cmdline}-character spawned command line), over the "
            f"{_CMDLINE_CHAR_LIMIT}-char command-line budget "
            f"({n_steps} step{'s' if n_steps != 1 else ''}); "
            "reduce steps or per-step payload")


def _sequence_ps2_scroll_preflight_lines(plan: list[dict]) -> list[str]:
    """Reject an out-of-range PS/2 scroll before any earlier step dispatches.

    The first-step case (index 0) keeps the existing per-step error shape so
    the frozen C6 check remains green. When a bad scroll appears after an
    earlier step, the plan exits before the step loop and reports every step
    without calling a mouse method.
    """
    bad = next(
        (i for i, s in enumerate(plan)
         if s["action"] == "scroll" and (int(s["delta"]) < -128 or int(s["delta"]) > 127)),
        None,
    )
    if bad is None or bad == 0:
        return []
    delta = int(plan[bad]["delta"])
    msg = f"PS/2 scroll delta out of signed 8-bit range (-128..127): {delta}"
    err_b64 = base64.b64encode(msg.encode("utf-8")).decode("ascii")
    lines = ["if ($md -eq 'ps2') {", "Write-Output 'MOUSE_PREFLIGHT_REFUSAL=ps2_scroll_range'"]
    for i in range(len(plan)):
        if i == bad:
            lines.append(f"Write-Output 'STEP={i} OK=0 ERR={err_b64}'")
        else:
            lines.append(f"Write-Output 'STEP={i} SKIPPED=1'")
    lines += ["exit 0", "}"]
    return lines


def _sequence_script(
    cfg, prelude: str, plan: list[dict], expect_frame_hash: str,
    expect_boot_epoch: int | None, timeout_s: int, width: int, height: int,
    remote: bool,
) -> str:
    """The one folded sequence process (frozen protocol): prelude(+identity
    guard) -> lookups -> boot epoch -> VMID=/EPOCH= emission -> preconditions
    (exit before any input on mismatch) -> the unrolled step blocks.

    Issue #81: the whole plan rides ONE command line, so a codes step's
    literal array (~4 script chars per code) can push the composed script past
    the CreateProcess budget. Oversized plans compact their largest literal
    arrays into the in-script base64 seed (see _sequence_step_block) until the
    script fits _SCRIPT_CHAR_BUDGET — the one-process/one-deadline/
    stop-on-failure contract and the delivered bytes are unchanged, and
    ordinary steps keep the literal array. When even full compaction cannot
    bring the plan under the real command-line budget (the compaction loop
    only shrinks codes steps), _reject_oversized_sequence_plan refuses the
    plan BEFORE any spawn — never launch an over-limit command line."""

    def build(compact: set[int]) -> str:
        uses_kb = any(s["action"] in ("codes", "text") for s in plan)
        uses_nonpositional_mouse = any(
            s["action"] in ("mouse_click_here", "button", "scroll") for s in plan)
        uses_positional = any(s["action"] == "mouse_positional" for s in plan)
        uses_mouse = uses_nonpositional_mouse or uses_positional
        uses_frames = bool(expect_frame_hash) or any(
            s["action"] == "wait_stable" for s in plan)
        text_steps = [s for s in plan if s["action"] == "text"]
        parts = [prelude, _VM_LOOKUP]
        if uses_kb:
            parts.append(_KEYBOARD_LOOKUP)
        if uses_mouse:
            parts.append(_MOUSE_SYNTHETIC)
            parts.append("$msp = 'Enabled' + 'State'\n")
            if uses_positional:
                parts += [
                    "if (-not $m) { throw 'no synthetic mouse device associated with the VM' }",
                    "if ($m.$msp -ne 2) { throw 'no synthetic mouse device usable by this guest' }",
                    "$mousePos = $m",
                ]
            if uses_nonpositional_mouse:
                parts += _sequence_mouse_selection_lines()
        if uses_positional:
            parts.append(_HEAD_LOOKUP)
        if uses_frames:
            parts.append(
                "$svc = Get-CimInstance -Namespace '" + _WMI_NS + "' "
                "-ClassName Msvm_VirtualSystemManagementService")
        # Boot epoch (issue #28): host WMI, credential-free — OnTimeInMilliseconds
        # relative to the host clock, so it is meaningful in firmware/WinPE.
        parts += [
            "$bootMs = $vm.OnTimeInMilliseconds",
            "$bootEpoch = [int]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - "
            "[int64]($bootMs / 1000))",
            "Write-Output ('VMID=' + $vmTarget)",
            "Write-Output ('EPOCH=' + $bootEpoch)",
        ]
        if uses_nonpositional_mouse:
            parts += [
                "Write-Output ('MOUSE_DEVICE=' + $md)",
                "Write-Output ('MOUSE_FALLBACK_REASON=' + $mfr)",
            ]
        if expect_frame_hash:
            parts += [
                "        $r = Invoke-CimMethod -InputObject $svc -MethodName "
                "GetVirtualSystemThumbnailImage -ErrorAction Stop -Arguments @{",
                "            TargetSystem = $vm",
                "            WidthPixels  = " + str(width),
                "            HeightPixels = " + str(height),
                "        }",
                "        if ($r.ReturnValue -ne 0) { throw ('GetVirtualSystemThumbnailImage "
                "failed with ReturnValue=' + $r.ReturnValue) }",
                "        $pxLen = 0; if ($r.ImageData -ne $null) { $pxLen = $r.ImageData.Length }",
                "        $pxWant = 4 + (" + str(width) + " * " + str(height) + " * 2)",
                "        if ($pxLen -ne $pxWant) { throw ('thumbnail payload length mismatch: "
                "got ' + $pxLen + ' bytes, expected ' + $pxWant) }",
                "        $sha0 = New-Object Security.Cryptography.SHA256Managed",
                "        $hash0 = ([System.BitConverter]::ToString("
                "$sha0.ComputeHash($r.ImageData, 4, $r.ImageData.Length - 4)) "
                "-replace '-','').ToLowerInvariant()",
                "        if ($hash0 -ne " + pswindows.ps_quote(expect_frame_hash) + ") {",
                "            [Console]::Error.WriteLine('console sequence precondition "
                "mismatch: frame_hash expected " + expect_frame_hash + " actual ' + $hash0)",
                "            exit 1",
                "        }",
            ]
        if expect_boot_epoch is not None:
            parts += [
                "        if ([math]::Abs($bootEpoch - " + str(int(expect_boot_epoch)) + ") -gt 5) {",
                "            [Console]::Error.WriteLine('console sequence precondition "
                "mismatch: boot_epoch expected " + str(int(expect_boot_epoch)) +
                " actual ' + $bootEpoch)",
                "            exit 1",
                "        }",
            ]
        # Text rides stdin, one base64 line per text step (the type_text rule).
        read_expr = "$payloads[$ti]" if remote else "[Console]::In.ReadLine()"
        if text_steps:
            if remote:
                parts.append(
                    "$payloads = @("
                    + ", ".join(f"$__p{i}" for i in range(len(text_steps))) + ")")
            parts.append("$ti = 0")
        parts.append("$seqFailed = $false")
        parts += _sequence_ps2_scroll_preflight_lines(plan)
        for i, step in enumerate(plan):
            parts += _sequence_step_block(
                i, step, read_expr, width, height, compact_codes=i in compact)
            if step["action"] == "text":
                parts.append("    $ti++")
        return "\n".join(parts)

    codes_steps = [i for i, s in enumerate(plan) if s["action"] == "codes"]
    compact: set[int] = set()
    script = build(compact)
    while len(script) > _SCRIPT_CHAR_BUDGET and len(compact) < len(codes_steps):
        remaining = [i for i in codes_steps if i not in compact]
        compact.add(max(remaining, key=lambda i: len(plan[i]["codes"])))
        script = build(compact)
    # Backstop for everything the loop could not shrink (no codes steps, or a
    # single compact step that still busts the budget): the plan either fits
    # the real CreateProcess command line or is refused before any spawn.
    _reject_oversized_sequence_plan(cfg, script, plan)
    return script


def _parse_sequence_steps(stdout: str) -> list[dict]:
    """Repeated STEP= records from RAW stdout lines (the single-value-per-key
    `_meta_lines` dict cannot carry them)."""
    steps: list[dict] = []
    for line in stdout.splitlines():
        m = re.match(
            r"STEP=(\d+) (OK=1|OK=0 ERR=([A-Za-z0-9+/=]+)|SKIPPED=1)( STOP=(\w+)"
            r"( HASH=([0-9a-f]*))?)?", line.strip())
        if not m:
            continue
        entry: dict = {"index": int(m.group(1))}
        if m.group(3):  # OK=0 ERR=<b64>
            try:
                entry["error"] = base64.b64decode(m.group(3)).decode("utf-8", "replace")
            except Exception:
                entry["error"] = "step failed"
            entry["ok"] = False
        elif "SKIPPED=1" in (m.group(2) or ""):
            entry["skipped"] = True
        else:
            entry["ok"] = True
        if m.group(5):
            entry["stop_reason"] = m.group(5)
        if m.group(7):
            entry["frame_hash"] = m.group(7)
        steps.append(entry)
    return steps


def _assert_point_in_rect(x: int, y: int, rect: list[int] | None) -> None:
    """Host-side band-membership rule shared by _scale_to_head and the
    sequence guard's plan-build validation (review round 1, Finding 1): a
    point outside the content rect is refused BEFORE any input dispatch so
    a refused guard step never bumps the ledger or spawns a script. This
    gate is deliberately STRICTER than _scale_to_head for out-of-frame
    points: the mapper clamps them (its band refusal is conditional on the
    point being in-frame), while a GUARDED step refuses any out-of-rect
    coordinate before dispatch — an out-of-frame coordinate on a commit
    action is caller error, so fail closed (review round 3 question,
    resolved as intended-stricter). A rect-less citation is a no-op
    (review round 2, Finding 1): the mapping keeps the anchor's full-frame
    fallback, exactly like _scale_to_head with no rect."""
    if rect is None:
        # A rect-less citation keeps the anchor's full-frame mapping (the
        # same fallback _scale_to_head applies), so there is nothing to
        # refuse here.
        return
    left, top, right, bottom = rect
    if x < left or x >= right or y < top or y >= bottom:
        raise ConsoleError(
            f"letterbox band point refused: ({x}, {y}) is outside the cited "
            f"capture's content rect {rect}; it has no head-space meaning"
        )


def _sequence_guard_prepare(
    ref: vmident.VMRef, verified_frame_hash: str, width: int, height: int,
) -> dict:
    """Plan-build-time guard validation for a sequence click step (F3b):
    the cited verification must be a registered, UNSHAPED capture of THIS VM
    whose registered frame_size, WHEN RECORDED, is exactly the sequence's
    (width, height) — a size-less citation (frame_size None, e.g. an
    explicitly registered out-of-band capture) falls through to the
    sequence's precondition capture, the same None fallback the single-click
    path's _commit_guard_record pins. Pixel-domain alignment when recorded:
    the sequence's expect_frame_hash precondition capture (which must equal
    the cited hash, checked by run_sequence) hashes the sequence size.
    Returns the record so its content_rect threads into the step's
    mapping."""
    record = _lookup_capture(
        verified_frame_hash, _ledger_key(ref.name, ref.id))
    if record is None:
        raise ConsoleError(
            "commit_unverified: the cited verification is unknown to this "
            "server process's capture registry for that VM"
        )
    if record["shaped"]:
        raise ConsoleError(
            "shaped frame has no head-space mapping; cite an unshaped capture"
        )
    if record["frame_size"] is not None and record["frame_size"] != (width, height):
        raise ConsoleError(
            "commit_unverified: the cited verification was registered at "
            f"{record['frame_size'][0]}x{record['frame_size'][1]}, not the "
            f"sequence's {width}x{height} pixel domain (expect_frame_hash "
            "captures at the sequence size)"
        )
    return record


def _sequence_guard_dispatch_check(
    ref: vmident.VMRef, verified_frame_hash: str,
) -> None:
    """Freshness re-check at dispatch, under the sequence lock (F3b): the
    plan was built milliseconds ago, but the property that matters — no
    input dispatched since the verification — is checked as late as
    possible. PRR-004: this is the freshness leg ONLY — the ALLOW audit
    lands in run_sequence after the in-script preconditions passed and the
    plan's own result parsed ok, so a refused precondition or a failed
    guarded step never leaves an allow-shaped audit row."""
    record = _lookup_capture(
        verified_frame_hash, _ledger_key(ref.name, ref.id))
    if record is None:
        raise ConsoleError(
            "commit_unverified: the cited verification is unknown to this "
            "server process's capture registry for that VM"
        )
    _commit_guard_freshness(record)


def _run_sequence_wmi(
    be, connect_ms: float, ref: vmident.VMRef, plan: list[dict],
    expect_frame_hash: str, expect_boot_epoch: int | None,
    timeout_s: int, width: int, height: int,
    guard_verified_hash: str = "",
) -> dict:
    """run_sequence over the in-process WMI backend: the same contract as the
    folded script — ONE lock acquisition spanning the boot-epoch read, the
    preconditions, and every step (nothing a raw input could do can slip
    between a passed precondition and the first input), per-step results,
    stop-on-failure. A guarded click step (F3b) re-checks freshness inside
    that lock right after the frame precondition matched — the precondition
    capture IS the guard's live-frame verification — and compares the cited
    record's head against the live head before the step dispatches (PRR-028,
    parity with the single-click path and the PS lane's in-script compare).
    Its ALLOW audit is step-gated exactly like the PS lane's (PRR-018): the
    row lands only when the guarded step's parsed entry is ok."""
    started = time.monotonic()
    phase_dicts: list[dict] = []
    steps_out: list[dict] = []
    try:
        with _input_lock(ref):
            try:
                boot_epoch: int | None = be.boot_epoch(ref.id)
            except (wmiconsole.WMIError, AttributeError) as exc:
                raise ConsoleError(str(exc)) from None
            if expect_boot_epoch is not None and (
                    boot_epoch is None or abs(boot_epoch - int(expect_boot_epoch)) > 5):
                return {
                    "ok": False, "error_class": "precondition", "steps": [],
                    "precondition": "boot_epoch",
                    "vm_name": ref.name, "boot_epoch": boot_epoch,
                    "timings": _wmi_timings(connect_ms),
                }
            if expect_frame_hash:
                raw, t = be.capture(ref.id, width, height)
                phase_dicts.append(t)
                actual = _frame_hash(raw)
                if actual != expect_frame_hash:
                    return {
                        "ok": False, "error_class": "precondition", "steps": [],
                        "precondition": "frame_hash",
                        "vm_name": ref.name, "boot_epoch": boot_epoch,
                        "frame_hash": actual, "hash_domain": HASH_DOMAIN,
                        "timings": _wmi_timings(connect_ms, *phase_dicts),
                    }
                if guard_verified_hash:
                    # The precondition capture just matched the cited hash —
                    # the guard's live-frame leg — so the head compare and
                    # freshness remain.
                    record = _lookup_capture(
                        guard_verified_hash, _ledger_key(ref.name, ref.id))
                    if record is None:
                        raise ConsoleError(
                            "commit_unverified: the cited verification is "
                            "unknown to this server process's capture registry "
                            "for that VM"
                        )
                    # PRR-028 (review round 2, F1): the cited record's head
                    # must match the LIVE head before the guarded positional
                    # step dispatches — parity with the single-click path's
                    # _check_cited_head and the PS lane's in-script
                    # %CITEDHEAD compare (kept there). Both heads known and
                    # differing refuses with the same "stale frame" wording
                    # and zero device input; an unknown head on either side
                    # falls through to the step's own head-unavailable error.
                    guard_head, _t = _be_head(be, ref.id)
                    _check_cited_head(record, guard_head)
                    _commit_guard_freshness(record)
            for i, step in enumerate(plan):
                try:
                    # The input bump moved INTO _sequence_wmi_step (review
                    # round 1, Finding 1): a step refused by its own
                    # validation (band point, unknown key name, …) dispatches
                    # no device call and must not stale a later guard — the
                    # bump lands only where a device call is about to go out.
                    _r, t = _sequence_wmi_step(be, ref, step, width, height)
                except (ConsoleError, wmiconsole.WMIError,
                        wmiconsole.BackendUnavailable) as exc:
                    # Per-step failure (issue-28 contract, both transports): the
                    # failed step is reported and the rest skipped — never a
                    # whole-call raise that drops the executed prefix.
                    phase_dicts.append({})
                    steps_out.append({"index": i, "ok": False, "error": str(exc)})
                    for j in range(i + 1, len(plan)):
                        steps_out.append({"index": j, "skipped": True})
                    break
                phase_dicts.append(t)
                entry: dict = {"index": i, **_r}
                steps_out.append(entry)
                if not entry.get("ok", True):
                    for j in range(i + 1, len(plan)):
                        steps_out.append({"index": j, "skipped": True})
                    break
    except (wmiconsole.WMIError, wmiconsole.BackendUnavailable) as exc:
        raise ConsoleError(str(exc)) from None
    if guard_verified_hash:
        # PRR-018 (review round 2, F4): the WMI lane's ALLOW audit is
        # step-gated exactly like the PS lane's (PRR-004) — the row lands
        # only when the guarded step's parsed entry is ok (plan index 0 by
        # the plan-shape rule), never on a precondition refusal or a
        # failed/skipped guarded step. It may sit outside the lock: the
        # audit does not guard freshness.
        guard_entry = next(
            (e for e in steps_out if e.get("index") == 0), None)
        if guard_entry is not None and guard_entry.get("ok"):
            _audit_commit_guard(ref.name)
    out: dict = {
        "ok": True, "vm_name": ref.name,
        "steps": steps_out,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "timings": _wmi_timings(connect_ms, *phase_dicts),
    }
    if boot_epoch is not None:
        out["boot_epoch"] = boot_epoch
    return out


def _sequence_wmi_step(be, ref: vmident.VMRef, step: dict, width: int, height: int):
    """One validated plan step over the WMI backend primitives (lock-free:
    the caller holds the console lock). Waits reuse the frozen stable-poll
    state machine shape; deadline is a reported stop reason, not a failure."""
    action = step["action"]
    if action == "codes":
        _bump_input(ref)
        _r, t = be.type_scancodes(ref.id, step["codes"])
        return {"ok": True}, t
    if action == "text":
        _bump_input(ref)
        _r, t = be.type_text(ref.id, step["text"])
        return {"ok": True}, t
    if action == "mouse_positional":
        head, t_head = be.head_resolution(ref.id)
        # head resolution refusal lives in _scale_to_head (single guard for
        # every call site, including this lane); a guarded click step threads
        # its cited content_rect through the same rect-relative mapping. The
        # input bump lands AFTER _scale_to_head succeeds — a band-refused
        # step dispatches nothing and must not stale a later guard.
        hx, hy = _scale_to_head(
            step["x"], step["y"], step["fw"], step["fh"], head,
            content_rect=step.get("content_rect"))
        _bump_input(ref)
        _r, t = be.mouse_move(ref.id, hx, hy)
        if step["click"]:
            _r2, t2 = be.mouse_click(ref.id, step["button"], hx, hy)
            return {"ok": True, "head_x": hx, "head_y": hy}, {**t_head, **t2}
        return {"ok": True, "head_x": hx, "head_y": hy}, {**t_head, **t}
    if action == "mouse_click_here":
        _bump_input(ref)
        _r, t = be.mouse_click(ref.id, step["button"])
        return {"ok": True}, t
    if action == "button":
        _bump_input(ref)
        _r, t = be.mouse_button(ref.id, step["button"], step["is_down"])
        return {"ok": True}, t
    if action == "scroll":
        _bump_input(ref)
        _r, t = be.mouse_scroll(ref.id, step["delta"])
        return {"ok": True}, t
    # wait_stable: poll be.capture under the same in-lock region, mirroring
    # _wait_frame_stable_wmi's transition table.
    max_polls = math.ceil(step["timeout_s"] * 1000 / step["interval_ms"])
    polls, last_hash, raw = 0, "", None
    baseline = step["baseline"]
    ref_hash = baseline
    last_change: float | None = None
    move_seen = False
    started = time.monotonic()
    stop = "deadline"
    while polls < max_polls:
        if time.monotonic() - started >= step["timeout_s"]:
            stop = "deadline"
            break
        raw, t = be.capture(ref.id, width, height)
        polls += 1
        h = _frame_hash(raw)
        last_hash = h
        now = time.monotonic()
        if not ref_hash:
            ref_hash = h
            last_change = now
        elif h != ref_hash:
            ref_hash = h
            last_change = now
            move_seen = True
        if last_change is not None and (now - last_change) * 1000 >= step["stable_ms"]:
            stop = "stable"
            break
        if polls >= max_polls or time.monotonic() - started >= step["timeout_s"]:
            # Transition table shared with the folded script AND the
            # in-sequence PS wait block (which emits the same unchanged/
            # deadline distinction since the PRR-004 fix): "my input did
            # nothing" (supplied baseline, never differed) is distinguishable
            # from an honest deadline.
            if baseline and polls > 0 and not move_seen:
                stop = "unchanged"
            else:
                stop = "deadline"
            break
        time.sleep(step["interval_ms"] / 1000.0)
    entry = {"ok": True, "stop_reason": stop}
    if last_hash:
        entry["frame_hash"] = last_hash
    return entry, {}


def run_sequence(
    cfg: Config, vm_name: str = "", steps: list[dict] | None = None, vm_id: str = "",
    expect_frame_hash: str = "", expect_boot_epoch: int | None = None,
    timeout_s: int = 60, request_key: str = "", width: int = 640, height: int = 480,
) -> dict:
    """Run a validated batch of console actions as ONE plan: host-side
    validation of every step before anything spawns, ONE per-VM console lock
    acquisition for the whole sequence, ONE PowerShell process after GUID
    resolution, preconditions (frame hash / boot epoch) evaluated inside the
    locked region before the first input, per-step results with
    stop-on-failure (later steps reported skipped, never dropped), and text
    riding stdin base64 exactly like type_text. Bounded: at most 50 steps,
    every wait budget capped by `timeout_s`, PowerShell child deadline at
    `timeout_s + 15`. Policy: console_input category; no confirm parameter.

    With `request_key`, an uncertain post-dispatch outcome (a timed-out leg)
    is recorded once as UNKNOWN and a retry with the same key returns the
    recorded result instead of re-driving the guest (no automatic replay).
    request_key is a caller-managed namespace — keep keys unique per plan; the
    replay lookup runs before addressing/policy checks. UNKNOWN recording and
    deadline enforcement are PowerShell-transport behaviors (the WMI transport
    has no per-call timeout and does not record UNKNOWN).

    vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given

    Returns: {ok, vm_name, boot_epoch, steps: [{index, ok, ...}]} or
    {ok: false, error_class: "precondition"|"unknown", ...}
    """
    policy.require_category(cfg, "console_input", f"run {len(steps or [])}-step console sequence on '{vm_name}'")
    # Name gate only when a name was supplied (issue #8's both-forms contract):
    # a vm_id-only call is validated through the GUID shape gate in the resolve
    # leg; an empty name still falls through to that same both-empty check there.
    if vm_name:
        vmident.checked_caller_name(vm_name)
    if expect_frame_hash and not re.fullmatch(r"[0-9a-f]{64}", expect_frame_hash):
        raise ValueError("expect_frame_hash must be an empty string or a 64-char hex sha256")
    if expect_boot_epoch is not None and type(expect_boot_epoch) is not int:
        raise ValueError("expect_boot_epoch must be an integer epoch second value or None")
    if type(timeout_s) is not int or timeout_s < 1:
        raise ValueError("timeout_s must be a positive integer")
    if not (160 <= width <= 4096 and 160 <= height <= 4096):
        raise ValueError("width/height must be within 160..4096")
    plan = _validate_sequence_steps(steps or [], timeout_s)
    # Issue #126 (F3b): a guarded click step REQUIRES the composition
    # expect_frame_hash == verified_frame_hash — the sequence's precondition
    # capture is the guard's live-frame verification, so the guard adds no
    # capture of its own inside the plan.
    guard_step = next((s for s in plan if s.get("commit_guard")), None)
    if guard_step is not None and expect_frame_hash != guard_step["verified_frame_hash"]:
        raise ValueError(
            "a guarded click step requires expect_frame_hash equal to its "
            "verified_frame_hash (the precondition capture IS the live-frame "
            "verification of the guard)")
    if guard_step is not None and (
            guard_step.get("fw") != width or guard_step.get("fh") != height):
        raise ValueError(
            "a guarded click step must carry frame_width/frame_height equal to "
            "the sequence's width/height (the guard maps the step's coordinates "
            "through the cited verification's pixel domain)")
    if request_key:
        recorded = _lookup_unknown(request_key)
        if recorded is not None:
            return recorded
    be, connect_ms = _try_backend(cfg)
    if be is not None:
        ref_wmi: vmident.VMRef | None = None
        try:
            ref_wmi = _wmi_ref(be, cfg, vm_name, vm_id)
        except wmiconsole.BackendUnavailable:
            be = None
        if be is not None:
            assert ref_wmi is not None
            if guard_step is not None:
                guard_record = _sequence_guard_prepare(
                    ref_wmi, guard_step["verified_frame_hash"], width, height)
                guard_step["content_rect"] = guard_record["content_rect"]
                _assert_point_in_rect(
                    guard_step["x"], guard_step["y"],
                    guard_step["content_rect"])
            return _run_sequence_wmi(
                be, connect_ms, ref_wmi, plan, expect_frame_hash,
                expect_boot_epoch, timeout_s, width, height,
                guard_verified_hash=(
                    guard_step["verified_frame_hash"] if guard_step else ""))
    timing = _PsTiming()
    prelude, ref = _vm_prelude(cfg, vm_name, vm_id, timing, guarded=True)
    if guard_step is not None:
        guard_record = _sequence_guard_prepare(
            ref, guard_step["verified_frame_hash"], width, height)
        guard_step["content_rect"] = guard_record["content_rect"]
        guard_step["cited_head"] = guard_record["head_resolution"]
        _assert_point_in_rect(
            guard_step["x"], guard_step["y"], guard_step["content_rect"])
    started = time.monotonic()
    remote = pswindows.hyperv_host(cfg) is not None
    script = _sequence_script(
        cfg, prelude, plan, expect_frame_hash, expect_boot_epoch, timeout_s,
        width, height, remote)
    text_payloads = [pswindows.utf8_b64(s["text"]) for s in plan if s["action"] == "text"]
    # PRR-017: the ledger bump is decided AFTER the result is parsed, and
    # (review round 2, F2) the parse AND the bump run INSIDE the held input
    # lock — the bump lands BEFORE the lock releases. Parsing outside the
    # lock opened a freshness window: a guarded click on the same VM racing
    # the parse saw a ledger the about-to-land bump had not reached yet and
    # allowed against it. A plan the in-script precondition refused
    # dispatched no input and must not stale a later guard; a wait-only plan
    # dispatches no input at all. An ok result and a timed-out leg (delivery
    # unknowable) bump — the conservative answer (see the module ledger
    # comment above for the full rule).
    has_input_steps = any(s["action"] != "wait_stable" for s in plan)

    def _bump_if_input_plan() -> None:
        if has_input_steps:
            _bump_input(ref)

    steps_out: list[dict] = []
    boot_epoch = None
    with _input_lock(ref):
        if guard_step is not None:
            # Freshness re-check at dispatch, under the sequence lock; the
            # in-script expect_frame_hash precondition is the live-frame leg
            # (PRR-004: the ALLOW audit moved past the result parse below —
            # a refused precondition writes no allow-shaped row).
            _sequence_guard_dispatch_check(
                ref, guard_step["verified_frame_hash"])
        result = _run(
            cfg, script,
            timeout_s=timeout_s + 15,
            stdin_b64="\n".join(text_payloads) if text_payloads else None,
            payload_lines=len(text_payloads),
            timing=timing,
        )
        if result.timed_out:
            steps_out = _parse_sequence_steps(result.stdout or "")
            _bump_if_input_plan()
            out: dict = {
                "ok": False, "error_class": "unknown", "vm_name": ref.name,
                "steps": steps_out,
                "note": ("the sequence leg timed out after input may have been sent; "
                         "whether the guest received the plan is unknowable — never "
                         "automatically replayed; a new plan requires a fresh explicit "
                         "request and precondition"),
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "timings": _ps_timings(timing),
            }
            if request_key:
                _record_unknown(request_key, out)
            return out
        if result.returncode not in (0, None):
            stderr = result.stderr or ""
            if "console sequence precondition mismatch" in stderr:
                kind = "boot_epoch" if "boot_epoch expected" in stderr else "frame_hash"
                actual = ""
                match = re.search(r"actual (\S+)", stderr)
                if match:
                    actual = match.group(1)
                env: dict = {
                    "ok": False, "error_class": "precondition", "steps": [],
                    "vm_name": ref.name, "precondition": kind,
                    "timings": _ps_timings(timing),
                }
                if kind == "frame_hash":
                    env["frame_hash"] = actual
                    env["hash_domain"] = HASH_DOMAIN
                else:
                    with_suppress = None
                    try:
                        with_suppress = int(actual)
                    except ValueError:
                        pass
                    env["boot_epoch"] = with_suppress
                return env
            _check_input_rc(result, "console sequence", vm_name)
        meta, _payload, _all_values = _meta_lines(result)
        if "VMID" in meta:
            guid = _parse_guid(meta, vm_name or ref.name)
            note_name_guid_hint(vm_name or ref.name, guid)
        boot_epoch = None
        if meta.get("EPOCH"):
            try:
                boot_epoch = int(meta["EPOCH"])
            except ValueError:
                boot_epoch = None
        steps_out = _parse_sequence_steps(result.stdout or "")
        if not steps_out:
            steps_out = [{"index": i, "ok": True} for i in range(len(plan))]
        if meta.get("MOUSE_PREFLIGHT_REFUSAL") != "ps2_scroll_range":
            _bump_if_input_plan()
    # The ALLOW audit stays after the lock: it does not guard freshness.
    if guard_step is not None:
        # PRR-004: audit the guard's allow only now — the in-script
        # preconditions passed AND the guarded click's own step parsed OK.
        # A precondition refusal (returned above) and a failed or skipped
        # guarded step write no allow-shaped row.
        guard_entry = next(
            (e for e in steps_out if e.get("index") == 0), None)
        if guard_entry is not None and guard_entry.get("ok"):
            _audit_commit_guard(ref.name)
    mouse_fields: dict = {}
    device = meta.get("MOUSE_DEVICE")
    if device in ("synthetic", "ps2"):
        mouse_fields["mouse_device"] = device
        if device == "ps2":
            mouse_fields["mouse_fallback_reason"] = meta.get("MOUSE_FALLBACK_REASON")
            mouse_fields["synthetic_return_value"] = None
        else:
            mouse_fields["mouse_fallback_reason"] = None
            mouse_indices = [
                i for i, s in enumerate(plan)
                if s["action"] in ("mouse_click_here", "button", "scroll", "mouse_positional")
            ]
            mouse_steps_ok = bool(mouse_indices) and all(
                i < len(steps_out) and steps_out[i].get("ok") is True
                for i in mouse_indices
            )
            mouse_fields["synthetic_return_value"] = 0 if mouse_steps_ok else None
    return {
        "ok": True, "vm_name": ref.name,
        **({"boot_epoch": boot_epoch} if boot_epoch is not None else {}),
        "steps": steps_out,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "timings": _ps_timings(timing),
        **mouse_fields,
    }


# ---------------------------------------------------------------------------
# issue #133 — input-idle reporting and the lease-bound per-VM heartbeat
# ---------------------------------------------------------------------------


def _idle_identity_keys(vm_name: str, vm_id: str) -> set[str]:
    """Every ledger key spelling under which an input to this VM could have
    been recorded — casefolded caller name, explicit id, and hint-resolved
    GUID (mirrors _input_seq_any_identity, issue #140: an identity-split
    lookup would under-report the idle time and fabricate freshness)."""
    keys: set[str] = set()
    if vm_name and vm_name.strip():
        keys.add(vm_name.strip().casefold())
    if vm_id and vm_id.strip():
        keys.add(vm_id.strip().casefold())
    with _HINT_LOCK:
        if vm_name and vm_name.strip():
            hint = _NAME_GUID_HINTS.get(vm_name.strip().casefold())
            if hint:
                keys.add(hint)
    return keys


def input_idle_s(vm_name: str = "", vm_id: str = "") -> float | None:
    """Seconds since the last console input was dispatched to that VM through
    THIS server process (issue #133 AC1); None when this process has never
    sent one — absence is honest; 0.0 would fabricate a fresh input.

    The NEWEST timestamp wins across every identity spelling (all-identity
    lookup, plan-critic PC6): a cold by-name input stamped under the name key
    must still be found once the hint map knows the GUID."""
    keys = _idle_identity_keys(vm_name, vm_id)
    newest: float | None = None
    with _LEDGER_LOCK:
        for k in keys:
            ts = _LAST_INPUT_TS.get(k)
            if ts is not None and (newest is None or ts > newest):
                newest = ts
    if newest is None:
        return None
    return max(0.0, time.monotonic() - newest)


_HEARTBEAT_MIN_INTERVAL_S = 0.05
_HEARTBEAT_MAX_INTERVAL_S = 3600.0
_HB_LOCK = threading.Lock()
_HEARTBEATS: dict[str, _Heartbeat] = {}


class _Heartbeat:
    """A lease-bound benign-key heartbeat (issue #133 AC2/AC3).

    One heartbeat per VM. Every beat REVALIDATES the bound lease before it
    dispatches and dispatches with that lease PRESENTED (set_presented_lease)
    so the per-call vm_lock row adopts the lease instead of colliding with
    it (issue #23 presented-lease discipline; PC2-2). A released or expired
    lease stops the typing — never an orphan keypress stream into a VM nobody
    owns. Timer-chain pattern: operations.py's detached beat (daemon, stop
    Event checked first)."""

    def __init__(
        self, cfg: Config, vm_name: str, vm_id: str, key: str,
        interval_s: float, lease_id: str, fencing_token: int,
        agent: str | None,
    ) -> None:
        self.cfg = cfg
        self.vm_name = vm_name
        self.vm_id = vm_id
        self.key = key
        self.interval_s = interval_s
        self.lease_id = lease_id
        self.fencing_token = fencing_token
        self.agent = agent
        self.stop_event = threading.Event()
        self.timer: threading.Timer | None = None
        self.sent = 0

    def start(self) -> None:
        self._schedule()

    def _schedule(self) -> None:
        if self.stop_event.is_set():
            return
        self.timer = threading.Timer(self.interval_s, self._fire)
        self.timer.daemon = True
        self.timer.start()

    def _lease_alive(self) -> bool:
        try:
            leases.authorize(
                self.cfg, self.lease_id, self.fencing_token, self.agent,
                "console", vm_hint=self.vm_id, vm_name_hint=self.vm_name,
            )
        except Exception:  # any lease failure (unknown/expired/fenced/
            return False   # conflict/not-owned) forfeits the right to type
        return True

    def _fire(self) -> None:
        if self.stop_event.is_set():
            return
        if not self._lease_alive():
            self.stop()
            return
        token = leases.set_presented_lease(self.lease_id)
        try:
            press_key(self.cfg, vm_name=self.vm_name, key=self.key,
                      vm_id=self.vm_id)
            self.sent += 1
        except Exception:  # noqa: BLE001 — a failed beat neither kills the
            pass           # chain nor leaks; liveness re-checks next beat
        finally:
            leases.reset_presented_lease(token)
        if not self.stop_event.is_set():
            self._schedule()

    def stop(self) -> None:
        self.stop_event.set()
        timer = self.timer
        if timer is not None:
            timer.cancel()


def heartbeat_enable(
    cfg: Config, *, vm_name: str = "", vm_id: str = "", key: str = "shift",
    interval_s: float = 5.0, lease_id: str = "", fencing_token: int = 0,
    agent: str | None = None,
) -> dict:
    """Enable (or replace) the per-VM heartbeat. A live console lease is
    REQUIRED and re-authorized here; every beat revalidates it. A single
    benign KEY NAME only, resolved through the same table as press_key —
    raw scancode payloads are refused (the heartbeat must not become an
    input oracle)."""
    policy.require_category(
        cfg, "console_input", f"heartbeat {key!r} on '{vm_name}' console")
    if not isinstance(key, str) or not key.strip():
        raise ValueError("heartbeat key must be a single benign key name")
    resolved_key = key.strip().lower()
    try:
        _scancodes_for_key(resolved_key)
    except ValueError as exc:
        raise ValueError(
            f"heartbeat key {key!r} is not a recognized single key name"
        ) from exc
    try:
        interval = float(interval_s)
    except (TypeError, ValueError) as exc:
        raise ValueError("interval_s must be a number") from exc
    if not (_HEARTBEAT_MIN_INTERVAL_S <= interval <= _HEARTBEAT_MAX_INTERVAL_S):
        raise ValueError(
            f"interval_s must be within {_HEARTBEAT_MIN_INTERVAL_S}.."
            f"{_HEARTBEAT_MAX_INTERVAL_S} seconds")
    if not lease_id:
        raise ValueError("heartbeat requires a live console lease")
    # Bind the lease up front: an unknown/expired/fenced citation must fail
    # at enable, not on the first beat (fail-closed, and the caller learns
    # immediately). Agent match is enforced by authorize (PC3-6 owner rules).
    leases.authorize(cfg, lease_id, int(fencing_token), agent, "console",
                     vm_hint=vm_id, vm_name_hint=vm_name)
    hb = _Heartbeat(cfg, vm_name, vm_id, resolved_key, interval,
                    lease_id, int(fencing_token), agent)
    # issue #152 review F-002 (round-2 residual): resolve the key and insert
    # the chain as ONE atomic hint->HB chain (PRR-005 mutator pattern) so a
    # concurrent hint learn either migrates the pre-existing chain or waits;
    # it can never migrate nothing and leave this insertion under a stale
    # name key. Lock order hint -> HB, same as the migration above.
    with _HINT_LOCK:
        key_id = _ledger_key_unlocked(vm_name, vm_id)
        if not key_id:
            raise ValueError("heartbeat needs a vm_name or vm_id")
        with _HB_LOCK:
            prior = _HEARTBEATS.pop(key_id, None)
            _HEARTBEATS[key_id] = hb
    if prior is not None:
        prior.stop()
    hb.start()
    return {
        "ok": True, "vm_name": vm_name, "key": resolved_key,
        "interval_s": interval, "lease_id": lease_id, "enabled": True,
    }


def heartbeat_disable(cfg: Config, *, vm_name: str = "",
                      vm_id: str = "", agent: str | None = None,
                      lease_id: str = "") -> dict:
    """Stop this VM's heartbeat. Owner check (final-critic C6): a caller
    may only stop a heartbeat bound to a lease it owns; an unmatched
    lease_id or holder refuses without touching the timer."""
    # Resolve the identity and look up the chain as ONE atomic hint->HB
    # chain (review round-9: a hint learn migrating name->GUID between the
    # split resolve and lookup made disable report ok/enabled=False while
    # the live timer moved to the GUID key). Lock order hint -> HB, same as
    # the migration block and the enable insertion.
    with _HINT_LOCK:
        key_id = _ledger_key_unlocked(vm_name, vm_id)
        with _HB_LOCK:
            hb = _HEARTBEATS.get(key_id) if key_id else None
    if hb is None:
        return {"ok": True, "vm_name": vm_name, "enabled": False}
    # Authorize with the heartbeat's OWN bound token (not 0 — the
    # fencing counter is >= 1 after an explicit lease), and require the
    # cited lease to be the one this heartbeat is bound to (final-critic
    # R2-C1). A mismatch is an explicit refusal, never a silent ok:true.
    if lease_id and lease_id != hb.lease_id:
        return {"ok": False, "error": "heartbeat belongs to another lease",
                "error_class": "invalid"}
    if (lease_id or hb.lease_id) and hb.agent != agent:
        return {"ok": False, "error": "heartbeat belongs to another agent",
                "error_class": "invalid"}
    if lease_id or hb.lease_id:
        try:
            leases.authorize(cfg, hb.lease_id, hb.fencing_token, hb.agent,
                             "console", vm_hint=hb.vm_id,
                             vm_name_hint=hb.vm_name)
        except Exception:
            return {"ok": False,
                    "error": "heartbeat disable requires the owning live lease",
                    "error_class": "invalid"}
    with _HINT_LOCK:
        with _HB_LOCK:
            # Remove the VALIDATED object by identity, wherever it now
            # lives: re-enabling by the same owner replaces the dict entry
            # with a NEW object (popping by identity then finds nothing and
            # leaves the fresh timer alone — final-critic round-3 note), and
            # a concurrent hint migration re-keys the object to the GUID
            # (round-9: the identity search follows it there, so a disable
            # can never return ok while its timer survives under another
            # key).
            live_key = next((k for k, v in _HEARTBEATS.items()
                             if v is hb), None)
            if live_key is not None:
                _HEARTBEATS.pop(live_key, None)
    hb.stop()
    return {"ok": True, "vm_name": vm_name, "enabled": False}


def heartbeat_status(cfg: Config, *, vm_name: str = "",
                     vm_id: str = "") -> dict:
    # Same atomic hint->HB resolution as disable (review round-9): status
    # must not report a chain disabled/absent because a hint learn migrated
    # it between the split resolve and the lookup.
    with _HINT_LOCK:
        key_id = _ledger_key_unlocked(vm_name, vm_id)
        with _HB_LOCK:
            hb = _HEARTBEATS.get(key_id) if key_id else None
    return {
        "ok": True, "vm_name": vm_name,
        "enabled": hb is not None and not hb.stop_event.is_set(),
        "key": hb.key if hb else None,
        "interval_s": hb.interval_s if hb else None,
        "lease_id": hb.lease_id if hb else None,
        "sent": hb.sent if hb else 0,
    }


def stop_all_heartbeats() -> None:
    """Shutdown/test-isolation hook: stop and forget every heartbeat timer
    (a leaked timer is worse than a leaked dict; reset_input_ledger calls
    this so per-VM isolation covers the registry AND its threads)."""
    with _HB_LOCK:
        items = list(_HEARTBEATS.values())
        _HEARTBEATS.clear()
    for hb in items:
        hb.stop()


# ---------------------------------------------------------------------------
# issue #132 — coordinated multi-VM console sequences with barriers
# ---------------------------------------------------------------------------

_MULTI_MAX_PLANS = 8


def _split_plan_at_barriers(
    steps: list, barrier_names: list[str], plan_i: int,
) -> list[tuple[list[dict], str | None]]:
    """Validate one plan's barrier participation and split its step list into
    (raw_steps, following_barrier_name) pairs. The barrier markers observed in
    the plan must form the declared `barriers` sequence EXACTLY — every plan
    participates in every barrier, once, in order (full rendezvous, PC2-8);
    partial, duplicated, missing, or reordered participation is refused before
    any dispatch."""
    segments: list[tuple[list[dict], str | None]] = []
    observed: list[str] = []
    current: list[dict] = []
    for j, step in enumerate(steps):
        if not isinstance(step, dict):
            raise _step_fail(j, "step must be an object")
        if step.get("action") == "barrier":
            name = step.get("name")
            if not isinstance(name, str) or name.strip() not in barrier_names:
                raise _step_fail(j, f"unknown barrier name {name!r}")
            observed.append(name.strip())
            segments.append((current, name.strip()))
            current = []
        else:
            current.append(step)
    segments.append((current, None))
    if observed != barrier_names:
        raise ValueError(
            f"plan {plan_i}: barrier participation {observed!r} must equal "
            f"the declared barriers {barrier_names!r} exactly (every VM "
            "reaches every barrier, in order)")
    return segments


def run_sequence_multi(
    cfg: Config, plans: list, barriers: list | None = None,
    timeout_s: int = 60, width: int = 640, height: int = 480,
) -> dict:
    """Coordinate per-VM step lists with named barriers and host-clock
    timestamps (issue #132).

    Composition rules (frozen spec + plan-critic dispositions):
    * every step is dispatched as its OWN single-step engine call, so the
      host observes a genuine step boundary: a peer stops at its NEXT step
      when any VM fails (AC3/PC2-4) and every executed step carries REAL
      start/finish host timestamps (AC2 — never post-hoc labels).
    * barriers are coordinator-side rendezvous (one Condition per name): no
      step after a barrier starts until every plan's thread has arrived
      (AC1). Any failure ABORTS every pending barrier wait immediately
      (stop Event + notify_all — never a timeout-park, PC3-7) and every
      unexecuted remaining step reports ``skipped: true`` with synthesized
      stamps.
    * a coordinator-wide monotonic deadline bounds every barrier wait; on
      expiry all waits abort and tails report skipped (PC2-8: no plan can
      park forever on a peer that will never arrive).
    * per-VM locks never nest: each atomic engine call owns its own lock and
      releases it at the barrier, so there is no cross-VM lock ordering.
    * the lease/policy gate for every plan is the CALLER's responsibility and
      must have completed before this function runs (the AC4 refusal shape
      comes from the server-level gate, never from here).
    * the public single-VM hyperv_console_sequence tool is untouched.
    """
    if not isinstance(plans, list) or not (1 <= len(plans) <= _MULTI_MAX_PLANS):
        raise ValueError(
            f"plans must be a list of 1..{_MULTI_MAX_PLANS} per-VM plans")
    names = [str(b).strip() for b in (barriers or []) if str(b).strip()]
    if len(set(names)) != len(names):
        raise ValueError("barrier names must be unique")

    # Host-side validation of EVERY plan before any thread spawns (the #28
    # discipline): shape, barrier topology, per-segment step grammar.
    parsed: list[dict] = []
    for i, plan in enumerate(plans):
        if not isinstance(plan, dict):
            raise ValueError(f"plan {i}: object required")
        vm_name = str(plan.get("vm_name") or "")
        vm_id = str(plan.get("vm_id") or "")
        if not vm_name and not vm_id:
            raise ValueError(f"plan {i}: vm_name or vm_id is required")
        raw_steps = plan.get("steps")
        if not isinstance(raw_steps, list) or not raw_steps:
            raise ValueError(f"plan {i}: steps must be a non-empty list")
        segs = _split_plan_at_barriers(raw_steps, names, i)
        validated: list[tuple[list[dict], str | None]] = []
        index = 0
        for seg_raw, barrier in segs:
            items: list[dict] = []
            if seg_raw:
                norm = _validate_sequence_steps(seg_raw, timeout_s)
                if len(norm) != len(seg_raw):
                    raise ValueError(
                        f"plan {i}: validator row/step drift "
                        f"({len(norm)} rows vs {len(seg_raw)} steps)")
                for nrow, raw in zip(norm, seg_raw, strict=True):
                    items.append({
                        "index": index,
                        # report the CALLER's action name (press_key), not
                        # the engine's normalized kind (codes): the envelope
                        # mirrors what the plan said.
                        "action": str(raw.get("action")),
                        "nrow": nrow, "raw": raw,
                    })
                    index += 1
            validated.append((items, barrier))
        parsed.append({
            "vm_name": vm_name, "vm_id": vm_id,
            "segments": validated, "total_steps": index,
            # per-plan lease citation (the server gate validated/authorized
            # it BEFORE any thread started; presenting it here keeps each
            # worker's vm_lock call rows attributed to the plan's lease)
            "lease_id": str(plan.get("lease_id") or ""),
            "fencing_token": int(plan.get("fencing_token") or 0),
            # issue #132 initial preconditions: apply ONLY to this plan's
            # FIRST atomic engine call (review F3). Later steps change the
            # frame, so re-checking the initial hash would refuse a valid
            # plan. Validated by run_sequence itself on that first call.
            "expect_frame_hash": str(plan.get("expect_frame_hash") or ""),
            "expect_boot_epoch": plan.get("expect_boot_epoch"),
        })

    stop = threading.Event()
    plan_n = len(parsed)
    conds = {name: threading.Condition() for name in names}
    arrived = {name: 0 for name in names}
    deadline = time.monotonic() + max(1, timeout_s)
    results: list[dict | None] = [None] * plan_n

    def _abort_barriers() -> None:
        stop.set()
        for cond in conds.values():
            with cond:
                cond.notify_all()

    def _stamps() -> tuple[int, str]:
        return time.monotonic_ns(), datetime.now(timezone.utc).isoformat()

    def _skipped_row(index: int, action: str, name: str | None = None) -> dict:
        mono, wall = _stamps()
        row = {
            "index": index, "action": action, "ok": False,
            "skipped": True, "status": "skipped",
            "monotonic_ns": mono, "wall_utc": wall,
            "monotonic_end_ns": mono, "wall_end_utc": wall,
        }
        if name is not None:
            row["name"] = name
        return row

    def _worker(i: int, plan: dict) -> None:
        rows: list[dict] = []
        plan_ok = True
        for items, barrier in plan["segments"]:
            for item in items:
                if stop.is_set():
                    rows.append(_skipped_row(item["index"], item["action"]))
                    plan_ok = False
                    continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    _abort_barriers()
                    rows.append(_skipped_row(item["index"], item["action"]))
                    plan_ok = False
                    continue
                start_mono, start_wall = _stamps()
                lease_token = (leases.set_presented_lease(plan["lease_id"])
                               if plan["lease_id"] else None)
                first = item["index"] == 0
                try:
                    res = run_sequence(
                        cfg, vm_name=plan["vm_name"], steps=[item["raw"]],
                        vm_id=plan["vm_id"],
                        # apply the plan's initial preconditions once, on
                        # the first atomic call only (review F3)
                        expect_frame_hash=(plan["expect_frame_hash"] if first else ""),
                        expect_boot_epoch=(plan["expect_boot_epoch"] if first else None),
                        timeout_s=max(1, int(remaining)),
                        width=width, height=height,
                    )
                except Exception as exc:  # noqa: BLE001 — a raised step (bad
                    res = {"ok": False, "steps": [],  # vm identity etc.) is
                           "error": str(exc)[:300],   # a failure row, never
                           "error_class": "transport"}  # an escaping crash
                finally:
                    if lease_token is not None:
                        leases.reset_presented_lease(lease_token)
                end_mono, end_wall = _stamps()
                engine_rows = res.get("steps") or []
                erow = dict(engine_rows[0]) if engine_rows else {}
                erow["index"] = item["index"]
                erow.setdefault("action", item["action"])
                erow["monotonic_ns"] = start_mono
                erow["wall_utc"] = start_wall
                erow["monotonic_end_ns"] = end_mono
                erow["wall_end_utc"] = end_wall
                step_failed = (res.get("ok") is False) or (
                    erow.get("ok") is False)
                if step_failed:
                    erow["ok"] = False
                    if "error" not in erow and res.get("error"):
                        erow["error"] = res["error"]
                    if "error_class" not in erow and res.get("error_class"):
                        erow["error_class"] = res["error_class"]
                    plan_ok = False
                    _abort_barriers()
                rows.append(erow)
            if barrier is not None:
                if stop.is_set():
                    rows.append(_skipped_row(-1, "barrier", barrier))
                    plan_ok = False
                    continue
                cond = conds[barrier]
                with cond:
                    arrived[barrier] += 1
                    cond.notify_all()
                    while arrived[barrier] < plan_n and not stop.is_set():
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            break
                        cond.wait(min(0.05, rem))
                    reached = (arrived[barrier] >= plan_n
                               and not stop.is_set())
                if reached:
                    mono, wall = _stamps()
                    rows.append({
                        "index": -1, "action": "barrier", "name": barrier,
                        "ok": True, "skipped": False, "status": "arrived",
                        "monotonic_ns": mono, "wall_utc": wall,
                        "monotonic_end_ns": mono, "wall_end_utc": wall,
                    })
                else:
                    # never all-arrived (deadline expiry): abort everything so
                    # no plan parks, and report the barrier as skipped.
                    _abort_barriers()
                    rows.append(_skipped_row(-1, "barrier", barrier))
                    plan_ok = False
        results[i] = {"vm_name": plan["vm_name"], "ok": plan_ok, "steps": rows}

    threads = [
        threading.Thread(target=_worker, args=(i, plan), daemon=True,
                         name=f"hyperv-seq-multi-{i}")
        for i, plan in enumerate(parsed)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(1.0, deadline - time.monotonic()) + 30.0)
    for i, plan in enumerate(parsed):
        if results[i] is None:  # a thread that never published (join timeout)
            results[i] = {"vm_name": plan["vm_name"], "ok": False,
                          "steps": [], "error": "worker did not report"}
    overall_ok = all(bool((r or {}).get("ok")) for r in results)
    return {
        "ok": overall_ok,
        "results": results,
        "barriers": names,
    }
