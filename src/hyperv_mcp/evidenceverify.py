"""Independent admission and seal records for evidence runs (issue #159).

The evidence journal (``evidencejournal``) writes bytes INSIDE a run directory.
This module is the independent side of the record: it keeps append-only
records OUTSIDE that directory, under the durable state database's directory,
and it decides whether a run may be called complete. It never writes the
journal, frames or video bytes; it reads them, re-derives the manifest from
them, and publishes that manifest atomically only after a committed seal
accepts it.

Layout under ``verifier_root(cfg)``::

    roots/<sha256(canonical run_dir)>.claim   cross-process run-root claim
    runs/<run_id>/run.json                   run identity, owner and nonce
    runs/<run_id>/admission/<event_id>.json  one per bound call, before dispatch
    runs/<run_id>/dispatch/<event_id>.json   written when the call arms
    runs/<run_id>/outcome/<event_id>.json    written when the call finishes
    runs/<run_id>/failures/<event_id>-<n>.json  journal append failures
    runs/<run_id>/candidate-<generation>.json   staged manifest bytes (private)
    runs/<run_id>/seal-<generation>.json     the committed verifier reference
    runs/<run_id>/final.json                the final result of the close
    runs/<run_id>/close.claim               finalizer identity (observability)
    runs/<run_id>/close.claim.lock          the OS lock that owns the close

Records are written atomically (temp + fsync + ``os.replace``). The seal
commit uses ``os.link`` instead, so it fails when the generation already
exists: that is the single conditional commit every later reader trusts.

A reserved temp namespace (``.verifier-tmp.*``) in a run-directory root holds
this module's in-progress atomic writes. Those names are excluded from the
attested entry set and are NEVER deleted by the verifier: a crash can leave one
behind, and the close result discloses the count rather than destroy bytes it
cannot prove it owns.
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
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

#: Version of the acceptance policy recorded in every committed seal. A
#: reader that does not understand a policy version must not call it verified.
POLICY_VERSION = "1"

#: A finalizer claim is an OS-level exclusive lock (see ``take_close_claim``):
#: the operating system releases it when the process dies, so there is no
#: stale-claim takeover window and no read-then-replace race (review F-004).
CLAIM_HEARTBEAT_S = 0.25
#: How long a second closer waits for the first finalizer's result.
SEAL_WAIT_S = 30.0

#: Held claim locks: (resolved run dir, token) -> file descriptor. The lock
#: lives on the descriptor, not on the JSON file's contents.
_CLAIM_FDS: dict[tuple[str, str], int] = {}
_CLAIM_LOCK = threading.Lock()

_MANIFEST_NAME = "manifest.json"

#: Run ids are generated as ``uuid.uuid4().hex``; anything else is untrusted
#: input and must never reach a path join (review F-001).
_RUN_ID_RE = re.compile(r"[0-9a-f]{32}")

#: Bounds on a reader-derivation over an untrusted run directory (review F-006).
SCAN_MAX_DEPTH = 64
SCAN_MAX_ENTRIES = 400_000
SCAN_MAX_BYTES = 64 * 1024**3
MAX_ARTIFACT_BYTES = 2 * 1024**3
#: Entries VISITED by the bounded residue disclosure scan.
RESIDUE_SCAN_MAX_ENTRIES = 1000
#: A single JSON document (record, seal, manifest) larger than this is refused
#: rather than loaded into memory.
MAX_JSON_BYTES = 16 * 1024 * 1024
#: The journal is append-only and can be large; still finite.
MAX_JOURNAL_BYTES = 512 * 1024 * 1024

#: Reserved temp-name namespace for this module's atomic writes. Files with
#: this prefix in a run directory root are finalizer-owned residue, never
#: evidence; the cleanup below deletes only these (Stage-B R4).
_TEMP_PREFIX = ".verifier-tmp."
_TEMP_RE = re.compile(r"^\.verifier-tmp\..+\.\d+\.[0-9a-f]{8}\.tmp$")


class EvidenceVerifierError(RuntimeError):
    """Base error for admission/verifier record failures."""


class Incomplete(EvidenceVerifierError):
    """The bundle cannot be certified complete; ``reasons`` says why."""

    def __init__(self, reasons: Iterable[str]) -> None:
        self.reasons = [str(r) for r in reasons]
        super().__init__("; ".join(self.reasons))


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _json_bytes(doc: Any) -> bytes:
    return json.dumps(
        doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _canonical(path: str | os.PathLike[str]) -> str:
    return os.path.normcase(os.path.realpath(os.fspath(path)))


# ---- durable store primitives ---------------------------------------------

def verifier_root(cfg: Any) -> Path:
    """The verifier store root: beside the durable state database, never
    inside a run directory. ``resolve_state_db_path`` handles a null
    ``state_db_path`` exactly as the rest of the product does."""
    from . import statestore

    state_db = statestore.resolve_state_db_path(cfg)
    return Path(state_db).resolve().parent / "evidence-verifier"


def store_inside_run(cfg: Any, run_dir: str | Path) -> bool:
    """True when the verifier store sits at or under the run directory.

    That would put the independent records inside the directory the run
    writes, so the separation the seal exists to provide would be gone
    (review F-007).
    """
    store = _canonical(verifier_root(cfg))
    root = _canonical(run_dir)
    return store == root or store.startswith(root + os.sep)


def store_warning(cfg: Any) -> str:
    """A disclosed warning when the store is inside a host write root.

    Not a refusal: the default state location is under the user profile, which
    is commonly also a write root. The overlap is a configuration choice the
    operator must see (review F-007).
    """
    store = _canonical(verifier_root(cfg))
    for raw in getattr(cfg, "host_write_roots", None) or []:
        root = _canonical(raw)
        if store == root or store.startswith(root + os.sep):
            return (
                f"the verifier store {store} is inside the host write root "
                f"{raw}: an agent that can write there can rewrite the "
                "independent records; set state_db_path outside the agent's "
                "write roots to preserve the separation")
    return ""


def _temp_path(path: Path) -> Path:
    return path.with_name(
        f"{_TEMP_PREFIX}{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")


def _atomic_write(path: Path, payload: bytes) -> None:
    from . import fsidentity

    lease = fsidentity._ACTIVE_LEASE.get()
    if lease is not None:
        lease.validate()
        try:
            path.relative_to(lease.root)
        except ValueError:
            pass
        else:
            path = lease.operation_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if lease is not None:
        lease.validate()
    tmp = _temp_path(path)
    fd = os.open(
        tmp,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
        0o600,
    )
    try:
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        if lease is not None:
            lease.validate()
        os.replace(tmp, path)
        if lease is not None:
            lease.validate()
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _exclusive_write(path: Path, payload: bytes) -> bool:
    """Write ``payload`` to ``path`` iff it does not exist, atomically.

    Returns True when this caller created the file, False when another
    writer already did. ``os.link`` is the conditional commit: the content is
    durable before the name exists, and the name can be created only once.
    """
    from . import fsidentity

    lease = fsidentity._ACTIVE_LEASE.get()
    if lease is not None:
        lease.validate()
        try:
            path.relative_to(lease.root)
        except ValueError:
            pass
        else:
            path = lease.operation_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if lease is not None:
        lease.validate()
    tmp = _temp_path(path)
    fd = os.open(
        tmp,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
        0o600,
    )
    linked = False
    try:
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        if lease is not None:
            lease.validate()
        try:
            os.link(tmp, path)
            linked = True
        except FileExistsError:
            return False
        if lease is not None:
            lease.validate()
        return True
    except BaseException:
        if linked:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        if lease is not None:
            try:
                lease.validate()
            except BaseException:
                if linked:
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
                raise


def _read_bytes_bounded(path: Path, limit: int) -> bytes:
    """Read at most ``limit`` bytes from a verified regular file.

    The opened handle must have the identity (volume, file index, size) of the
    path taken before the open, so a link or a replacement cannot redirect the
    read (Stage-B R10, closeout R1). A larger document is refused, not loaded.
    """
    before = os.lstat(path)
    with open(path, "rb") as fh:
        after = os.fstat(fh.fileno())
        if ((before.st_ino, before.st_dev, before.st_size)
                != (after.st_ino, after.st_dev, after.st_size)):
            raise ValueError(f"{path.name} changed identity while it was opened")
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds the {limit}-byte read limit")
    return data


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        doc = json.loads(
            _read_bytes_bounded(path, MAX_JSON_BYTES).decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def read_json_doc(path: Path) -> dict[str, Any] | None:
    """Bounded, forgiving read of a JSON object (public form of ``_read_json``)."""
    return _read_json(path)


def read_bytes_bounded(path: Path, limit: int = MAX_JSON_BYTES) -> bytes:
    """Bounded read for callers outside this module (recovery paths)."""
    return _read_bytes_bounded(path, limit)


def _docs(directory: Path) -> list[dict[str, Any]]:
    if not directory.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.json")):
        doc = _read_json(path)
        if doc is not None:
            out.append(doc)
    return out


# ---- run identity ---------------------------------------------------------

def _runs_dir(cfg: Any) -> Path:
    return verifier_root(cfg) / "runs"


def validate_run_id(run_id: Any) -> str:
    """Return ``run_id`` only when it is exactly a generated id.

    Every path join goes through here: an absolute path, a drive-relative
    path, ``..`` segments or a UNC prefix would otherwise escape the
    verifier store (review F-001).
    """
    value = str(run_id or "")
    if not _RUN_ID_RE.fullmatch(value):
        raise ValueError(
            "run_id must be exactly 32 lowercase hexadecimal characters")
    return value


def _run_dir(cfg: Any, run_id: str) -> Path:
    base = _runs_dir(cfg)
    child = base / validate_run_id(run_id)
    # Defense in depth behind the format check: the resolved child must stay
    # under the runs root even if the store root itself is a reparse point.
    base_key = _canonical(base)
    child_key = _canonical(child)
    try:
        contained = os.path.commonpath([base_key, child_key]) == base_key
    except ValueError:  # different drives
        contained = False
    if not contained or child_key == base_key:
        raise ValueError("run_id escapes the verifier store")
    return child


def root_identity(path: str | Path) -> tuple[str, str]:
    """Return volume and directory file identity for an opened root."""
    from . import fsidentity

    return fsidentity.root_identity(path)


# Keep the production provider identifiable when tests replace this seam.
_DEFAULT_ROOT_IDENTITY = root_identity


def _recorded_identity(document: dict[str, Any]) -> tuple[str, str] | None:
    volume = document.get("volume_serial_number")
    file_id = document.get("directory_file_id")
    if (not isinstance(volume, str) or not isinstance(file_id, str)
            or not volume or not file_id):
        return None
    return volume, file_id


def create_run(cfg: Any, *, run_id: str, run_dir: str | Path, owner: str | None,
               vms: list[str], video: bool, nonce: str,
               identity: tuple[str, str] | None = None) -> dict[str, Any]:
    if identity is None:
        identity = root_identity(run_dir)
    if (not isinstance(identity, tuple) or len(identity) != 2
            or any(not isinstance(part, str) or not part for part in identity)):
        raise ValueError("filesystem root identity is incomplete")
    from . import fsidentity
    active_lease = fsidentity._ACTIVE_LEASE.get()
    if active_lease is not None:
        active_lease.validate()
    doc = {
        "run_id": run_id,
        "run_dir": str(run_dir),
        "run_dir_key": _canonical(run_dir),
        "volume_serial_number": str(identity[0]),
        "directory_file_id": str(identity[1]),
        "owner": owner,
        "vms": list(vms or []),
        "video": bool(video),
        "nonce": nonce,
        "policy_version": POLICY_VERSION,
        "created_at": _now(),
    }
    _atomic_write(_run_dir(cfg, run_id) / "run.json", _json_bytes(doc))
    if active_lease is not None:
        active_lease.validate()
    return doc


def _run_docs(cfg: Any) -> list[dict[str, Any]]:
    base = _runs_dir(cfg)
    if not base.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for child in sorted(base.iterdir()):
        if child.is_dir():
            doc = _read_json(child / "run.json")
            if doc is not None:
                out.append(doc)
    return out


def find_run(cfg: Any, run_id: str) -> dict[str, Any] | None:
    return _read_json(_run_dir(cfg, run_id) / "run.json")


def find_run_by_dir(cfg: Any, run_dir: str | Path) -> dict[str, Any] | None:
    want = _canonical(run_dir)
    from . import fsidentity

    aborted = fsidentity.find_aborted_run_dirs(cfg)
    best: dict[str, Any] | None = None
    for doc in _run_docs(cfg):
        if doc.get("run_dir_key") != want:
            continue
        if doc.get("run_id") in aborted:
            continue
        if best is None or str(doc.get("created_at", "")) >= str(
            best.get("created_at", "")
        ):
            best = doc
    return best


def _run_with_identity(cfg: Any, run_id: str) -> dict[str, Any] | None:
    """Read the run admission record even after a successful claim release."""
    try:
        document = find_run(cfg, run_id)
    except ValueError:
        return None
    return document if isinstance(document, dict) else None


# ---- root claim -----------------------------------------------------------

def _root_claim_path(cfg: Any, run_dir: str | Path) -> Path:
    key = hashlib.sha256(_canonical(run_dir).encode("utf-8")).hexdigest()
    return verifier_root(cfg) / "roots" / f"{key}.claim"


def _identity_claim_path(cfg: Any, identity: tuple[str, str]) -> Path:
    key = hashlib.sha256(
        (str(identity[0]) + "\0" + str(identity[1])).encode("utf-8")
    ).hexdigest()
    return verifier_root(cfg) / "roots" / f"identity-{key}.claim"


def identity_claim_holder(cfg: Any, identity: tuple[str, str]) -> str:
    """Return the owner of an existing claim for this filesystem object."""
    claim = _read_json(_identity_claim_path(cfg, identity)) or {}
    return str(claim.get("run_id") or "")


def _claim_belongs(document: dict[str, Any] | None, run_id: str,
                   identity: tuple[str, str]) -> bool:
    return (document is not None and document.get("run_id") == run_id
            and _recorded_identity(document) == identity)


def _quarantine_claim(path: Path) -> None:
    """Move a claim to a unique quarantine without overwriting."""
    from . import fsidentity

    quarantine = path.parent / fsidentity._quarantine_name("claim")
    fsidentity._no_replace_move(path, quarantine)
    fsidentity._fsync_dir(path.parent)


def _rollback_identity_claim(path: Path, run_id: str,
                             identity: tuple[str, str]) -> None:
    """Quarantine only after the owned claim is revalidated as the same file."""
    try:
        if not _claim_belongs(_read_json(path), run_id, identity):
            return
        before = os.stat(path, follow_symlinks=False)
        if not _claim_belongs(_read_json(path), run_id, identity):
            return
        after = os.stat(path, follow_symlinks=False)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            return
        # Re-prove the pathname immediately before the move. If the object
        # changed or cannot be proved, leave the claim in place.
        final = os.stat(path, follow_symlinks=False)
        if (after.st_dev, after.st_ino) != (final.st_dev, final.st_ino):
            return
        _quarantine_claim(path)
    except OSError:
        pass


def claim_root(cfg: Any, run_dir: str | Path, run_id: str,
               identity: tuple[str, str] | None = None) -> tuple[bool, str]:
    if identity is None:
        identity = root_identity(run_dir)
    if (not isinstance(identity, tuple) or len(identity) != 2
            or any(not isinstance(part, str) or not part for part in identity)):
        raise ValueError("filesystem root identity is incomplete")
    from . import fsidentity

    path = _root_claim_path(cfg, run_dir)
    identity_path = _identity_claim_path(cfg, identity)
    existing = _read_json(path)
    if existing is not None and _recorded_identity(existing) is None:
        return False, str(existing.get("run_id") or "legacy path-only claim")
    aborted = fsidentity.find_aborted_run_dirs(cfg)
    if existing is not None and existing.get("run_id") != run_id:
        if existing.get("run_id") not in aborted:
            return False, str(existing.get("run_id") or "another run")
        _quarantine_claim(path)
    identity_existing = _read_json(identity_path)
    if (identity_existing is not None
            and identity_existing.get("run_id") != run_id
            and identity_existing.get("run_id") in
            fsidentity.find_aborted_run_dirs(cfg)):
        _quarantine_claim(identity_path)
    payload = _json_bytes({
        "run_id": run_id, "run_dir": str(run_dir),
        "volume_serial_number": str(identity[0]),
        "directory_file_id": str(identity[1]), "claimed_at": _now(),
    })
    transition = fsidentity.active_transition()
    # The identity claim is the atomic commit record. A crash after this write
    # leaves a fail-closed claim; the path claim is only a lookup aid.
    if not _exclusive_write(identity_path, payload):
        previous = _read_json(identity_path) or {}
        return False, str(previous.get("run_id") or "another run")
    if transition is not None:
        transition.add_claim(identity_path, fsidentity._quarantine_name("identity-claim"))
    try:
        if not _exclusive_write(path, payload):
            previous = _read_json(path) or {}
            _rollback_identity_claim(identity_path, run_id, identity)
            return False, str(previous.get("run_id") or "another run")
    except Exception:
        try:
            _rollback_identity_claim(identity_path, run_id, identity)
        finally:
            if _claim_belongs(_read_json(path), run_id, identity):
                _quarantine_claim(path)
        raise
    if transition is not None:
        transition.add_claim(path, fsidentity._quarantine_name("path-claim"))
    return True, ""


def _claim_entry_present(path: Path) -> bool:
    """Check directory entry presence without following symlinks."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ValueError(f"evidence root claim entry is unreadable: {exc}") from exc
    return True


def release_root(cfg: Any, run_dir: str | Path, run_id: str) -> None:
    run = _run_with_identity(cfg, run_id)
    if run is None or run.get("run_id") != run_id:
        raise ValueError("legacy or missing evidence root identity record")
    if _canonical(str(run.get("run_dir") or "")) != _canonical(run_dir):
        raise ValueError("evidence root identity record does not match the run directory")
    identity = _recorded_identity(run)
    if identity is None:
        raise ValueError("legacy path-only evidence root identity record")
    from . import fsidentity

    with fsidentity.acquire_identity(
            cfg, run_dir, identity, enforce_containment=False) as lease:
        path = _root_claim_path(cfg, run_dir)
        identity_path = _identity_claim_path(cfg, identity)
        path_doc = _read_json(path)
        identity_doc = _read_json(identity_path)
        if _claim_entry_present(path) and path_doc is None:
            raise ValueError("evidence root path claim is unreadable or malformed")
        if _claim_entry_present(identity_path) and identity_doc is None:
            raise ValueError("evidence root identity claim is unreadable or malformed")
        if path_doc is None and identity_doc is None:
            # A prior successful close already released both claims. Recovery
            # may need to restore a missing final.json after that point.
            return
        if path_doc is not None and not _claim_belongs(
                path_doc, run_id, identity):
            raise ValueError("evidence root path claim does not match")
        if identity_doc is None or not _claim_belongs(
                identity_doc, run_id, identity):
            raise ValueError("evidence root identity claim does not match")
        lease.validate()
        transition = fsidentity.active_transition()
        if transition is not None:
            transition.add_claim(path, fsidentity._quarantine_name("path-claim"))
            transition.add_claim(identity_path,
                                 fsidentity._quarantine_name("identity-claim"))
        # The identity claim remains the fail-closed lock until last. If a
        # prior attempt moved the path claim, finish that partial release.
        if path_doc is not None:
            _quarantine_claim(path)
        _quarantine_claim(identity_path)
        lease.validate()
        if transition is not None:
            transition.commit()


# ---- per-attempt admission ------------------------------------------------

def reserve_event(cfg: Any, run_id: str, *, tool: str,
                  vm_ids: Iterable[str]) -> dict[str, Any]:
    """Reserve one stable event id for a bound call, before dispatch."""
    rdir = _run_dir(cfg, run_id)
    run = find_run(cfg, run_id)
    expected = _recorded_identity(run or {})
    if expected is None or run is None:
        raise ValueError("legacy path-only evidence root identity record")
    from . import fsidentity

    active_lease = fsidentity._ACTIVE_LEASE.get()
    if active_lease is None:
        with fsidentity.acquire_identity(cfg, run["run_dir"], expected):
            return reserve_event(cfg, run_id, tool=tool, vm_ids=vm_ids)
    active_lease.validate()
    admission = rdir / "admission"
    seq = len(list(admission.glob("*.json"))) if admission.is_dir() else 0
    for _ in range(8):
        seq += 1
        event_id = f"evt-{seq:06d}-{uuid.uuid4().hex[:8]}"
        doc = {
            "run_id": run_id,
            "event_id": event_id,
            "seq": seq,
            "tool": tool,
            "vm_ids": sorted(str(v) for v in vm_ids),
            "created_at": _now(),
        }
        if _exclusive_write(admission / f"{event_id}.json", _json_bytes(doc)):
            if active_lease is not None:
                active_lease.validate()
            else:
                _check_stable_identity(run, expected)
            return doc
    raise EvidenceVerifierError("could not reserve a unique evidence event id")


def mark_dispatch(cfg: Any, run_id: str, event_id: str) -> None:
    active = _check_active_identity(cfg, run_id)
    path = _run_dir(cfg, run_id) / "dispatch" / f"{event_id}.json"
    if path.exists():
        active.validate()
        return
    _exclusive_write(
        path, _json_bytes({"event_id": event_id, "dispatched": True, "at": _now()})
    )
    active.validate()


def mark_outcome(cfg: Any, run_id: str, event_id: str, *, outcome: str,
                 appended: bool, line: dict[str, Any] | None = None) -> None:
    active = _check_active_identity(cfg, run_id)
    path = _run_dir(cfg, run_id) / "outcome" / f"{event_id}.json"
    if path.exists():
        active.validate()
        return
    doc: dict[str, Any] = {
        "event_id": event_id,
        "outcome": outcome,
        "appended": bool(appended),
        "at": _now(),
    }
    if line is not None:
        # Bind the record to the exact journal content it witnesses (review
        # F-005): arguments, result and frame hashes are covered by this digest.
        doc["line_digest"] = line_digest(line)
    _exclusive_write(path, _json_bytes(doc))
    active.validate()


def _check_stable_identity(run: dict[str, Any], expected: tuple[str, str]) -> None:
    if root_identity(str(run.get("run_dir") or "")) != expected:
        raise ValueError("evidence root identity changed")


def _check_active_identity(cfg: Any, run_id: str) -> Any:
    from . import fsidentity

    document = find_run(cfg, run_id)
    identity = _recorded_identity(document or {})
    lease = fsidentity._ACTIVE_LEASE.get()
    if identity is None:
        raise ValueError("legacy path-only evidence root identity record")
    if lease is None:
        raise ValueError("evidence root identity lease is required")
    lease.validate()
    lease_identity = lease.identity
    if lease_identity != identity:
        raise ValueError("evidence root identity lease does not match the run")
    return lease


def line_digest(line: dict[str, Any]) -> str:
    """Canonical digest of one journal line; the reader re-derives it from the
    parsed line, so it covers every field the line carries."""
    return hashlib.sha256(_json_bytes(line)).hexdigest()


def repair_outcomes(cfg: Any, run_id: str, lines: list[dict[str, Any]]) -> list[str]:
    """Write outcome records lost to a transient write failure.

    A repair is allowed only when the TRUSTED store already holds a failure
    record whose ``line_digest`` equals the current line: the witness is then
    reconstructed against a commitment made before any tampering window, never
    from the untrusted content alone (Stage-B review R1). Each repaired record
    is marked ``repaired`` so the seal discloses the recovery.
    """
    _check_active_identity(cfg, run_id)
    trusted: dict[str, set[str]] = {}
    for record in failures(cfg, run_id):
        digest = str(record.get("line_digest") or "")
        if digest:
            trusted.setdefault(str(record.get("event_id") or ""), set()).add(
                digest)
    resolved = outcomes(cfg, run_id)
    repaired: list[str] = []
    for line in lines:
        eid = str(line.get("event_id") or "")
        if not eid or eid in resolved:
            continue
        try:
            digest = line_digest(line)
        except (TypeError, ValueError, UnicodeEncodeError):
            continue
        if digest not in trusted.get(eid, set()):
            continue
        doc = {
            "event_id": eid,
            "outcome": str(line.get("outcome") or ""),
            "appended": True,
            "repaired": True,
            "at": _now(),
            "line_digest": digest,
        }
        if _exclusive_write(
            _run_dir(cfg, run_id) / "outcome" / f"{eid}.json", _json_bytes(doc)
        ):
            resolved[eid] = doc
            repaired.append(eid)
            _check_active_identity(cfg, run_id)
    return repaired


def ignored_residue(run_dir: Path) -> dict[str, Any]:
    """Reserved-namespace temp names present in the run root (bounded scan).

    They are excluded from attestation and NEVER deleted: a file with a
    reserved temp name could be an interrupted atomic write, but it could also
    be something an outside writer placed there, and the verifier must not
    destroy evidence it cannot prove it owns (Stage-B R4). The scan bounds the
    number of ENTRIES VISITED (not matches) and reports truncation, so the
    disclosure is honest about what it did not see (Stage-B R5).
    """
    names: list[str] = []
    visited = 0
    truncated = False
    error = ""
    try:
        with os.scandir(run_dir) as iterator:
            for entry in iterator:
                visited += 1
                if visited > RESIDUE_SCAN_MAX_ENTRIES:
                    truncated = True
                    break
                if _TEMP_RE.match(entry.name):
                    # Every excluded root entry is disclosed, whatever its
                    # type: matching directories and links are excluded from
                    # the manifest too (Stage-B R8).
                    names.append(entry.name)
    except OSError as exc:
        # An unreadable root means the disclosure itself is incomplete; say
        # so instead of reporting a clean zero (Stage-B R8).
        error = str(exc)
    return {"names": names, "scanned": visited, "truncated": truncated,
            "error": error}


def record_failure(cfg: Any, run_id: str, event_id: str, error: str,
                   *, line_digest: str = "") -> None:
    """Record a write failure durably.

    ``line_digest`` is the canonical digest of the journal line as it existed
    when the failure happened: it is the trusted commitment a later repair
    must match before an outcome record can be reconstructed from that line
    (Stage-B review R1).
    """
    failures = _run_dir(cfg, run_id) / "failures"
    doc: dict[str, Any] = {"event_id": event_id, "error": str(error), "at": _now()}
    if line_digest:
        doc["line_digest"] = line_digest
    for n in range(1, 100):
        if _exclusive_write(
            failures / f"{event_id}-{n}.json", _json_bytes(doc)
        ):
            return


def _by_event(directory: Path) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for doc in _docs(directory):
        eid = str(doc.get("event_id") or "")
        if eid:
            out[eid] = doc
    return out


def bad_records(cfg: Any, run_id: str) -> list[str]:
    """Record files that exist but cannot be parsed. Never silently dropped."""
    bad: list[str] = []
    rdir = _run_dir(cfg, run_id)
    for sub in ("admission", "dispatch", "outcome", "failures"):
        directory = rdir / sub
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.json")):
            if _read_json(path) is None:
                bad.append(f"{sub}/{path.name}")
    return bad


def admissions(cfg: Any, run_id: str) -> dict[str, dict[str, Any]]:
    return _by_event(_run_dir(cfg, run_id) / "admission")


def dispatches(cfg: Any, run_id: str) -> dict[str, dict[str, Any]]:
    return _by_event(_run_dir(cfg, run_id) / "dispatch")


def outcomes(cfg: Any, run_id: str) -> dict[str, dict[str, Any]]:
    return _by_event(_run_dir(cfg, run_id) / "outcome")


def failures(cfg: Any, run_id: str) -> list[dict[str, Any]]:
    return _docs(_run_dir(cfg, run_id) / "failures")


# ---- committed seal -------------------------------------------------------

def _seal_generation(path: Path) -> int:
    try:
        return int(path.stem.split("-", 1)[1])
    except (IndexError, ValueError):
        return 0


def seal_paths(cfg: Any, run_id: str) -> list[Path]:
    return sorted(
        (_run_dir(cfg, run_id)).glob("seal-*.json"), key=_seal_generation
    )


def next_generation(cfg: Any, run_id: str) -> int:
    existing = seal_paths(cfg, run_id)
    return (_seal_generation(existing[-1]) + 1) if existing else 1


def read_seal(cfg: Any, run_id: str) -> dict[str, Any] | None:
    paths = seal_paths(cfg, run_id)
    return _read_json(paths[-1]) if paths else None


def commit_seal(cfg: Any, run_id: str, *, generation: int, manifest_digest: str,
                event_ids: Iterable[str], finalizer_token: str) -> dict[str, Any] | None:
    """Conditionally commit the accepted reference. The single commit point."""
    _check_active_identity(cfg, run_id)
    path = _run_dir(cfg, run_id) / f"seal-{generation}.json"
    doc = {
        "run_id": run_id,
        "manifest_digest": manifest_digest,
        "policy_version": POLICY_VERSION,
        "seal_generation": generation,
        "event_ids": sorted(str(e) for e in event_ids),
        "finalizer_token": finalizer_token,
        "sealed_at": _now(),
    }
    if _exclusive_write(path, _json_bytes(doc)):
        _check_active_identity(cfg, run_id)
        return doc
    return _read_json(path)


def stage_candidate(cfg: Any, run_id: str, generation: int,
                    payload: bytes) -> Path:
    _check_active_identity(cfg, run_id)
    path = _run_dir(cfg, run_id) / f"candidate-{generation}.json"
    _check_active_identity(cfg, run_id)
    _atomic_write(path, payload)
    _check_active_identity(cfg, run_id)
    return path


def publish_manifest(path: Path, payload: bytes) -> None:
    """Publish the sealed manifest atomically (temp + replace)."""
    from . import fsidentity

    lease = fsidentity._ACTIVE_LEASE.get()
    if lease is None:
        raise ValueError("evidence root identity lease is required for publication")
    lease.validate()
    _atomic_write(path, payload)
    lease.validate()


def write_final(cfg: Any, run_id: str, result: dict[str, Any]) -> None:
    _check_active_identity(cfg, run_id)
    _atomic_write(_run_dir(cfg, run_id) / "final.json", _json_bytes(result))
    _check_active_identity(cfg, run_id)


def read_final(cfg: Any, run_id: str) -> dict[str, Any] | None:
    return _read_json(_run_dir(cfg, run_id) / "final.json")


# ---- finalizer claim ------------------------------------------------------

def _lock_claim_fd(fd: int) -> None:
    """Take an exclusive, non-blocking OS lock on byte 0 of ``fd``."""
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:  # pragma: no cover - POSIX lane
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined]


def _unlock_claim_fd(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
    else:  # pragma: no cover - POSIX lane
        import fcntl

        try:
            fcntl.flock(fd, fcntl.LOCK_UN)  # type: ignore[attr-defined]
        except OSError:
            pass


def _claim_path(cfg: Any, run_id: str) -> Path:
    return _run_dir(cfg, run_id) / "close.claim"


def _with_run_identity_lease(function):
    """Require a durable identity and matching lease for every mutation."""
    @functools.wraps(function)
    def wrapped(cfg: Any, run_id: str, *args, **kwargs):
        from . import fsidentity

        document = find_run(cfg, run_id)
        identity = _recorded_identity(document or {})
        run_dir = document.get("run_dir") if isinstance(document, dict) else None
        if (identity is None or not isinstance(run_dir, str) or not run_dir):
            raise ValueError("legacy or missing evidence root identity record")
        active = fsidentity._ACTIVE_LEASE.get()
        if active is not None:
            active.validate()
            if active.identity != identity:
                raise ValueError("evidence root identity lease does not match the run")
            token = fsidentity._ACTIVE_LEASE.set(active)
            try:
                return function(cfg, run_id, *args, **kwargs)
            finally:
                fsidentity._ACTIVE_LEASE.reset(token)
        with fsidentity.acquire_identity(
                cfg, run_dir, identity) as lease:
            token = fsidentity._ACTIVE_LEASE.set(lease)
            try:
                return function(cfg, run_id, *args, **kwargs)
            finally:
                fsidentity._ACTIVE_LEASE.reset(token)
    return wrapped


def _take_close_claim_lock(cfg: Any, run_id: str, token: str, *,
                           write_observability: bool) -> bool:
    """Take the independent close lock, optionally recording observability."""
    from . import fsidentity

    rdir = _run_dir(cfg, run_id)
    try:
        rdir.mkdir(parents=True, exist_ok=True)
        lock_path = rdir / "close.claim.lock"
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as exc:
        raise fsidentity.IdentityError(f"close claim store unavailable: {exc}") from exc
    try:
        _lock_claim_fd(fd)
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        if fsidentity._is_lock_busy(exc):
            return False
        raise fsidentity.IdentityError(f"close claim lock failed: {exc}") from exc
    with _CLAIM_LOCK:
        _CLAIM_FDS[(str(rdir), token)] = fd
    if write_observability:
        try:
            _atomic_write(
                _claim_path(cfg, run_id),
                _json_bytes({"token": token, "pid": os.getpid(),
                             "heartbeat_at": time.time()}),
            )
        except OSError:
            pass
    return True


@_with_run_identity_lease
def take_close_claim(cfg: Any, run_id: str, token: str) -> bool:
    """Become the one finalizer under a short evidence-root identity lease."""
    return _take_close_claim_lock(
        cfg, run_id, token, write_observability=True)


def probe_close_claim(cfg: Any, run_id: str, token: str) -> bool:
    """Check finalizer ownership without competing for a writer's root lease."""
    document = find_run(cfg, run_id)
    if _recorded_identity(document or {}) is None:
        raise ValueError("legacy or missing evidence root identity record")
    return _take_close_claim_lock(
        cfg, run_id, token, write_observability=False)


def take_close_claim_leased(cfg: Any, run_id: str, token: str) -> bool:
    """Production close-claim entry point; missing identity is a refusal."""
    return take_close_claim(cfg, run_id, token)


def _write_close_claim(cfg: Any, run_id: str, token: str) -> None:
    """Refresh observability without taking the evidence-root lease."""
    _atomic_write(
        _claim_path(cfg, run_id),
        _json_bytes({"token": token, "pid": os.getpid(),
                     "heartbeat_at": time.time()}),
    )


@_with_run_identity_lease
def refresh_close_claim(cfg: Any, run_id: str, token: str) -> None:
    """Rewrite the observability claim record for direct callers."""
    _write_close_claim(cfg, run_id, token)


def refresh_close_claim_leased(cfg: Any, run_id: str, token: str) -> None:
    """Heartbeat entry point; the close OS lock is its mutation authority."""
    document = find_run(cfg, run_id)
    if _recorded_identity(document or {}) is None:
        raise ValueError("legacy or missing evidence root identity record")
    _write_close_claim(cfg, run_id, token)


def claim_is_current(cfg: Any, run_id: str, token: str) -> bool:
    doc = _read_json(_claim_path(cfg, run_id)) or {}
    return doc.get("token") == token


def release_close_claim(cfg: Any, run_id: str, token: str) -> None:
    try:
        rdir = _run_dir(cfg, run_id)
    except ValueError:
        return
    with _CLAIM_LOCK:
        fd = _CLAIM_FDS.pop((str(rdir), token), None)
    if fd is None:
        return
    _unlock_claim_fd(fd)
    try:
        os.close(fd)
    except OSError:
        pass


class ClaimHeartbeat:
    """Keeps the observability claim record fresh while the finalizer works.

    The OS lock is the authority, so a transient write error must never stop
    the beats (review F-004); the next tick retries.
    """

    def __init__(self, cfg: Any, run_id: str, token: str,
                 leased: bool = False) -> None:
        self._cfg = cfg
        self._run_id = run_id
        self._token = token
        self._leased = leased
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._beat, name="evidence-close-claim", daemon=True
        )

    def _beat(self) -> None:
        while not self._stop.wait(CLAIM_HEARTBEAT_S):
            try:
                refresh = (refresh_close_claim_leased if self._leased
                           else refresh_close_claim)
                refresh(self._cfg, self._run_id, self._token)
            except Exception:  # noqa: BLE001 - retried on the next tick
                continue

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)


def _wait_for_final_impl(cfg: Any, run_id: str, timeout: float,
                         claim) -> dict[str, Any] | None:
    """Poll durable results without holding the root lease between probes."""
    from . import fsidentity

    deadline = time.monotonic() + timeout
    next_probe = time.monotonic() + 0.5
    while True:
        # final.json is in the independent verifier store. Its read needs no
        # root lease; the claim probe acquires a short lease inside claim().
        final = read_final(cfg, run_id)
        if final is not None:
            return final
        now = time.monotonic()
        if now >= deadline:
            return None
        if now >= next_probe:
            next_probe = now + 0.5
            probe = uuid.uuid4().hex
            try:
                claimed = claim(cfg, run_id, probe)
            except fsidentity.LockContention:
                claimed = False
            if claimed:
                release_close_claim(cfg, run_id, probe)
                return read_final(cfg, run_id)
        time.sleep(0.05)


def wait_for_final(cfg: Any, run_id: str, timeout: float = SEAL_WAIT_S) -> dict[str, Any] | None:
    """Wait for a finalizer without monopolizing its root identity lease."""
    document = find_run(cfg, run_id)
    identity = _recorded_identity(document or {})
    if identity is None or not isinstance(document, dict):
        raise ValueError("legacy or missing evidence root identity record")
    return _wait_for_final_impl(cfg, run_id, timeout, probe_close_claim)


def wait_for_final_leased(cfg: Any, run_id: str,
                          timeout: float = SEAL_WAIT_S) -> dict[str, Any] | None:
    """Wait for a finalizer only with a durable identity-bearing run record."""
    return wait_for_final(cfg, run_id, timeout)


# ---- reading and verifying the bundle -------------------------------------

def _journal_path(run_dir: Path) -> Path:
    return run_dir / "journal.jsonl"


def journal_lines(run_dir: Path) -> list[dict[str, Any]]:
    """Parse the journal; a malformed or undecodable line is an incomplete
    bundle, not a skip. Reads are bounded and a pathological nesting depth is
    a verdict, never a raised RecursionError (review F-006)."""
    path = _journal_path(run_dir)
    if not path.is_file():
        return []
    try:
        text = _read_bytes_bounded(path, MAX_JOURNAL_BYTES).decode("utf-8")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise Incomplete([f"journal is unreadable or not UTF-8: {exc}"]) from exc
    out: list[dict[str, Any]] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            doc = json.loads(raw)
        except RecursionError as exc:
            raise Incomplete(
                [f"journal line {number} is nested too deeply"]) from exc
        except ValueError as exc:
            raise Incomplete([f"journal line {number} is malformed: {exc}"]) from exc
        if not isinstance(doc, dict):
            raise Incomplete([f"journal line {number} is not an object"])
        out.append(doc)
    return out


def _reparse_attributes(st: os.stat_result) -> bool:
    """True when a stat result carries the Windows reparse-point attribute."""
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)


def _is_reparse_point(path: Path) -> bool:
    """True for a symlink/junction on any platform (never descend into one)."""
    try:
        if os.name == "nt":
            return _reparse_attributes(path.stat(follow_symlinks=False))
        return path.is_symlink()
    except OSError:
        return True


def _hash_file(path: Path, budget: list[int], rel: str) -> str:
    """Stream one file through sha256 under shared byte budgets.

    The limits are enforced DURING the read (Stage-B R3), so a file that grows
    after any stat can never make this allocate past them. The opened handle is
    bound to the entry that was validated: its identity (volume/file index,
    size) must equal the ``lstat`` taken before the open, so a replacement
    between the link check and the open is refused (Stage-B R10).
    """
    digest = hashlib.sha256()
    total = 0
    try:
        before = os.lstat(path)
        with path.open("rb") as fh:
            after = os.fstat(fh.fileno())
            if ((before.st_ino, before.st_dev, before.st_size)
                    != (after.st_ino, after.st_dev, after.st_size)):
                raise Incomplete(
                    [f"artifact {rel} changed identity while it was opened"])
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ARTIFACT_BYTES:
                    raise Incomplete(
                        [f"artifact {rel} exceeds the "
                         f"{MAX_ARTIFACT_BYTES}-byte limit"])
                budget[0] -= len(chunk)
                if budget[0] < 0:
                    raise Incomplete(
                        ["the run directory exceeds the scan byte limit"])
                digest.update(chunk)
    except OSError as exc:
        raise Incomplete([f"artifact {rel} is unreadable: {exc}"]) from exc
    return digest.hexdigest()


def scan_run_dir(run_dir: Path) -> dict[str, str]:
    """sha256 of every regular file except the manifest itself.

    Iterative, bounded walk (review F-006, Stage-B R5): entries are consumed
    one at a time from ``os.scandir`` and the caps are enforced WHILE
    iterating, so a huge directory is never materialized; reparse points and
    symlinks are never followed; each file is streamed so one huge artifact
    cannot exhaust memory. An unreadable or over-limit entry makes the bundle
    incomplete - it is never skipped.
    """
    entries: dict[str, str] = {}
    budget = [SCAN_MAX_BYTES]
    seen_entries = 0
    stack: list[tuple[Path, int]] = [(run_dir, 0)]
    while stack:
        current, depth = stack.pop()
        # Re-validate at descent time, not only when the child was queued: a
        # queued directory can be replaced before it is opened (Stage-B R11).
        try:
            before = os.lstat(current)
        except OSError as exc:
            raise Incomplete(
                [f"run directory is unreadable: {exc}"]) from exc
        if depth > 0 and (
                os.path.islink(current)
                or (os.name == "nt" and _reparse_attributes(before))):
            raise Incomplete(
                ["the run directory contains a nested link; refusing to "
                 "follow it"])
        try:
            iterator = os.scandir(current)
        except OSError as exc:
            raise Incomplete(
                [f"run directory is unreadable: {exc}"]) from exc
        with iterator:
            # Bind the traverse to the object that was validated: a swap to a
            # link between the check above and this open changes the followed
            # identity and is refused.
            try:
                after = os.stat(current)
            except OSError as exc:
                raise Incomplete(
                    [f"run directory is unreadable: {exc}"]) from exc
            if (before.st_ino, before.st_dev) != (after.st_ino, after.st_dev):
                raise Incomplete(
                    ["the run directory changed identity while it was opened"])
            for entry in iterator:
                seen_entries += 1
                if seen_entries > SCAN_MAX_ENTRIES:
                    raise Incomplete(
                        [f"run directory has more than {SCAN_MAX_ENTRIES} "
                         "entries"])
                child = Path(entry.path)
                rel = child.relative_to(run_dir).as_posix()
                if rel == _MANIFEST_NAME:
                    continue
                if depth == 0 and _TEMP_RE.match(entry.name):
                    # Reserved ROOT temp namespace only: never attested, never
                    # deleted (see ignored_residue). A nested entry keeps its
                    # ordinary attested meaning, so nothing is silently
                    # excluded (Stage-B R4).
                    continue
                if _is_reparse_point(child):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if depth + 1 > SCAN_MAX_DEPTH:
                        raise Incomplete(
                            [f"run directory is deeper than {SCAN_MAX_DEPTH} "
                             "levels"])
                    stack.append((child, depth + 1))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                entries[rel] = _hash_file(child, budget, rel)
    return entries


def manifest_bytes(run_id: str, generation: int, event_ids: Iterable[str],
                   entries: dict[str, str]) -> bytes:
    """Deterministic manifest bytes: no timestamp, POSIX paths, sorted keys."""
    return _json_bytes({
        "run_id": run_id,
        "policy_version": POLICY_VERSION,
        "seal_generation": int(generation),
        "events": sorted(str(e) for e in event_ids),
        "entries": {k: entries[k] for k in sorted(entries)},
    })


def _verify_sealed_unleased(cfg: Any, run: dict[str, Any]) -> dict[str, Any]:
    """Re-derive a sealed bundle and return the reader's public verdict."""
    run_id = str(run.get("run_id") or "")
    try:
        validate_run_id(run_id)
    except ValueError:
        return _verdict(False, run_id, "",
                        ["the durable run record carries an invalid run id"])
    run_dir = Path(str(run.get("run_dir") or ""))
    recorded = _recorded_identity(run)
    if recorded is None:
        return _verdict(False, run_id, "", [
            "legacy path-only evidence root identity record is not accepted"])
    seal = read_seal(cfg, run_id)
    if seal is None:
        return _verdict(False, run_id, "", ["no committed verifier reference"])
    reasons: list[str] = []
    manifest_path = run_dir / _MANIFEST_NAME
    try:
        manifest_raw = _read_bytes_bounded(manifest_path, MAX_JSON_BYTES)
    except OSError as exc:
        return _verdict(False, run_id, "", [f"manifest is unreadable: {exc}"])
    except ValueError as exc:
        return _verdict(False, run_id, "", [f"manifest is too large: {exc}"])
    digest = hashlib.sha256(manifest_raw).hexdigest()
    if digest != str(seal.get("manifest_digest") or ""):
        reasons.append("manifest digest does not match the committed reference")
    try:
        manifest = json.loads(manifest_raw)
    except RecursionError:
        return _verdict(False, run_id, digest,
                        reasons + ["manifest is nested too deeply"])
    except ValueError:
        return _verdict(False, run_id, digest,
                        reasons + ["manifest is not valid JSON (interrupted seal)"])
    if not isinstance(manifest, dict):
        return _verdict(False, run_id, digest, reasons + ["manifest is not an object"])
    if manifest.get("run_id") != run_id:
        reasons.append("manifest run id does not match the durable run record")
    entries = manifest.get("entries")
    if not isinstance(entries, dict):
        return _verdict(False, run_id, digest, reasons + ["manifest has no entries"])
    try:
        actual = scan_run_dir(run_dir)
    except Incomplete as exc:
        return _verdict(False, run_id, digest, reasons + exc.reasons)
    missing = sorted(set(entries) - set(actual))
    extra = sorted(set(actual) - set(entries))
    if missing:
        reasons.append("manifest lists missing paths: " + ", ".join(missing))
    if extra:
        reasons.append("run directory has paths the manifest omits: "
                       + ", ".join(extra))
    for rel in sorted(set(entries) & set(actual)):
        if str(entries[rel]) != actual[rel]:
            reasons.append(f"digest mismatch for {rel}")
    try:
        lines = journal_lines(run_dir)
    except Incomplete as exc:
        return _verdict(False, run_id, digest, reasons + exc.reasons)
    # The committed reference is the acceptance anchor: the journal must
    # carry exactly its event set, and a policy we do not know cannot be
    # called verified.
    seal_ids = sorted(str(e) for e in seal.get("event_ids") or [])
    line_ids = sorted(str(line.get("event_id") or "") for line in lines)
    if seal_ids != line_ids:
        reasons.append("journal event ids do not match the committed reference")
    policy = str(seal.get("policy_version") or "")
    if policy != POLICY_VERSION:
        reasons.append(f"unknown verifier policy version {policy!r}")
    bad = bad_records(cfg, run_id)
    if bad:
        reasons.append("malformed verifier records: " + ", ".join(bad))
    reasons.extend(event_reasons(cfg, run_id, lines))
    verdict = _verdict(not reasons, run_id, digest, reasons)
    verdict["seal_generation"] = int(seal.get("seal_generation") or 0)
    verdict["policy_version"] = str(seal.get("policy_version") or POLICY_VERSION)
    return verdict


def verify_sealed(cfg: Any, run: dict[str, Any], *,
                  enforce_containment: bool = True,
                  authorize: bool = True) -> dict[str, Any]:
    """Re-derive a sealed bundle while its claimed root identity is leased."""
    run_id = str(run.get("run_id") or "")
    identity = _recorded_identity(run)
    if identity is None:
        durable = find_run(cfg, run_id)
        durable_identity = _recorded_identity(durable or {})
        requested_dir = run.get("run_dir")
        durable_dir = durable.get("run_dir") if isinstance(durable, dict) else None
        if durable_identity is None:
            return _verdict(False, run_id, "", [
                "legacy path-only evidence root identity record is not accepted"])
        if (not isinstance(requested_dir, str) or not requested_dir
                or not isinstance(durable_dir, str) or not durable_dir
                or _canonical(requested_dir) != _canonical(durable_dir)):
            return _verdict(False, run_id, "", [
                "evidence root identity record does not match the durable run directory"])
        assert isinstance(durable, dict)
        run = durable
        identity = durable_identity
    run_dir = Path(str(run.get("run_dir") or ""))
    try:
        from . import fsidentity

        with fsidentity.acquire_identity(
                cfg, run_dir, identity,
                enforce_containment=enforce_containment) as lease:
            verdict = _verify_sealed_unleased(cfg, run)
            if enforce_containment:
                from . import policy

                policy.check_host_write(cfg, str(run_dir))
            lease.validate()
            return verdict
    except Exception as exc:
        return _verdict(False, run_id, "", [
            f"evidence root identity or containment refusal: {exc}"])


def event_reasons(cfg: Any, run_id: str, lines: list[dict[str, Any]]) -> list[str]:
    """Every contradiction between the journal and the durable witnesses.

    Compares the line's identity facts against its admission record (tool,
    sequence, VM identities) and its witnessed content digest against the
    outcome record, so a run owner cannot rewrite arguments, results or frame
    hashes between the call and the seal (review F-005).
    """
    reasons: list[str] = []
    admitted = admissions(cfg, run_id)
    dispatched = dispatches(cfg, run_id)
    resolved = outcomes(cfg, run_id)
    seen: list[str] = []
    for line in lines:
        eid = str(line.get("event_id") or "")
        if not eid:
            reasons.append("a journal line carries no event id")
            continue
        seen.append(eid)
        admission = admitted.get(eid)
        if admission is None:
            reasons.append(f"journal event {eid} has no admission record")
        else:
            if str(admission.get("tool") or "") != str(line.get("tool") or ""):
                reasons.append(
                    f"tool fact for {eid} contradicts its admission record")
            try:
                same_seq = int(admission.get("seq") or 0) == int(
                    line.get("event_seq") or 0)
            except (TypeError, ValueError):
                same_seq = False
            if not same_seq:
                reasons.append(
                    f"sequence fact for {eid} contradicts its admission record")
            if not isinstance(line.get("vm_ids"), list):
                reasons.append(
                    f"journal event {eid} carries no vm identity witness")
            else:
                line_vms = sorted(str(v) for v in (line.get("vm_ids") or []))
                admitted_vms = sorted(
                    str(v) for v in (admission.get("vm_ids") or []))
                if line_vms != admitted_vms:
                    reasons.append(
                        f"vm identity fact for {eid} contradicts its admission "
                        "record")
        recorded = bool(line.get("dispatched"))
        if recorded != (eid in dispatched):
            reasons.append(
                f"dispatch fact for {eid} contradicts the admission record"
            )
        outcome = resolved.get(eid)
        if outcome is None:
            reasons.append(f"journal event {eid} has no outcome record")
        else:
            if str(line.get("outcome")) != str(outcome.get("outcome")):
                reasons.append(f"outcome fact for {eid} contradicts its record")
            expected = str(outcome.get("line_digest") or "")
            if not expected:
                reasons.append(
                    f"outcome record for {eid} carries no content witness")
            else:
                try:
                    actual = line_digest(line)
                except (TypeError, ValueError, UnicodeEncodeError):
                    actual = ""
                if actual != expected:
                    reasons.append(
                        f"content digest for {eid} contradicts its outcome "
                        "record")
    duplicates = sorted(e for e, n in Counter(seen).items() if n > 1)
    if duplicates:
        reasons.append("duplicate event ids: " + ", ".join(duplicates))
    missing = sorted(set(admitted) - set(seen))
    if missing:
        reasons.append("admitted events absent from the journal: "
                       + ", ".join(missing))
    extra = sorted(set(seen) - set(admitted))
    if extra:
        reasons.append("journal events never admitted: " + ", ".join(extra))
    failed = failures(cfg, run_id)
    # A failure record for an event whose line exists was an outcome-witness
    # write failure, repaired from that line at close (review F-002); only a
    # failure with no line means lost evidence.
    line_ids = set(seen)
    blocking = [f for f in failed
                if str(f.get("event_id") or "") not in line_ids]
    if blocking:
        reasons.append(
            f"{len(blocking)} journal append failure(s) recorded; the run is "
            "incomplete"
        )
    return reasons


def _verdict(ok: bool, run_id: str, digest: str, reasons: list[str]) -> dict[str, Any]:
    return {
        "ok": bool(ok),
        "verified": bool(ok),
        "run_id": run_id,
        "manifest_digest": digest,
        "policy_version": POLICY_VERSION,
        "seal_generation": 0,
        "reasons": list(reasons),
    }
