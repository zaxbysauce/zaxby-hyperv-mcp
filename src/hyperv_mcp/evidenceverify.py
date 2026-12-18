"""Independent admission and seal records for evidence runs (issue #159).

The evidence journal (``evidencejournal``) writes bytes INSIDE a run directory.
This module is the independent side of the record: it keeps append-only
records OUTSIDE that directory, under the durable state database's directory,
and it decides whether a run may be called complete. It never writes the
journal, frames, video or manifest bytes; it reads them and records facts
about them.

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
    runs/<run_id>/close.claim               current finalizer ownership

Records are written atomically (temp + fsync + ``os.replace``). The seal
commit uses ``os.link`` instead, so it fails when the generation already
exists: that is the single conditional commit every later reader trusts.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

#: Version of the acceptance policy recorded in every committed seal. A
#: reader that does not understand a policy version must not call it verified.
POLICY_VERSION = "1"

#: A finalizer claim is live while its heartbeat is this fresh and its pid is
#: alive; otherwise a later closer may take it over.
CLAIM_LIVE_S = 5.0
CLAIM_HEARTBEAT_S = 0.25
#: How long a second closer waits for the first finalizer's result.
SEAL_WAIT_S = 30.0

_MANIFEST_NAME = "manifest.json"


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


def _atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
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
        os.replace(tmp, path)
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
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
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
        try:
            os.link(tmp, path)
        except FileExistsError:
            return False
        return True
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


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


def _run_dir(cfg: Any, run_id: str) -> Path:
    return _runs_dir(cfg) / run_id


def create_run(cfg: Any, *, run_id: str, run_dir: str | Path, owner: str | None,
               vms: list[str], video: bool, nonce: str) -> dict[str, Any]:
    doc = {
        "run_id": run_id,
        "run_dir": str(run_dir),
        "run_dir_key": _canonical(run_dir),
        "owner": owner,
        "vms": list(vms or []),
        "video": bool(video),
        "nonce": nonce,
        "policy_version": POLICY_VERSION,
        "created_at": _now(),
    }
    _atomic_write(_run_dir(cfg, run_id) / "run.json", _json_bytes(doc))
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
    best: dict[str, Any] | None = None
    for doc in _run_docs(cfg):
        if doc.get("run_dir_key") == want:
            if best is None or str(doc.get("created_at", "")) >= str(
                best.get("created_at", "")
            ):
                best = doc
    return best


# ---- root claim -----------------------------------------------------------

def _root_claim_path(cfg: Any, run_dir: str | Path) -> Path:
    key = hashlib.sha256(_canonical(run_dir).encode("utf-8")).hexdigest()
    return verifier_root(cfg) / "roots" / f"{key}.claim"


def claim_root(cfg: Any, run_dir: str | Path, run_id: str) -> tuple[bool, str]:
    path = _root_claim_path(cfg, run_dir)
    payload = _json_bytes(
        {"run_id": run_id, "run_dir": str(run_dir), "claimed_at": _now()}
    )
    if _exclusive_write(path, payload):
        return True, ""
    previous = _read_json(path) or {}
    return False, str(previous.get("run_id") or "another run")


def release_root(cfg: Any, run_dir: str | Path, run_id: str) -> None:
    path = _root_claim_path(cfg, run_dir)
    doc = _read_json(path)
    if doc is not None and doc.get("run_id") == run_id:
        try:
            os.unlink(path)
        except OSError:
            pass


# ---- per-attempt admission ------------------------------------------------

def reserve_event(cfg: Any, run_id: str, *, tool: str,
                  vm_ids: Iterable[str]) -> dict[str, Any]:
    """Reserve one stable event id for a bound call, before dispatch."""
    rdir = _run_dir(cfg, run_id)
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
            return doc
    raise EvidenceVerifierError("could not reserve a unique evidence event id")


def mark_dispatch(cfg: Any, run_id: str, event_id: str) -> None:
    path = _run_dir(cfg, run_id) / "dispatch" / f"{event_id}.json"
    if path.exists():
        return
    _exclusive_write(
        path, _json_bytes({"event_id": event_id, "dispatched": True, "at": _now()})
    )


def mark_outcome(cfg: Any, run_id: str, event_id: str, *, outcome: str,
                 appended: bool) -> None:
    path = _run_dir(cfg, run_id) / "outcome" / f"{event_id}.json"
    if path.exists():
        return
    _exclusive_write(
        path,
        _json_bytes({
            "event_id": event_id,
            "outcome": outcome,
            "appended": bool(appended),
            "at": _now(),
        }),
    )


def record_failure(cfg: Any, run_id: str, event_id: str, error: str) -> None:
    failures = _run_dir(cfg, run_id) / "failures"
    for n in range(1, 100):
        if _exclusive_write(
            failures / f"{event_id}-{n}.json",
            _json_bytes({"event_id": event_id, "error": str(error), "at": _now()}),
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
        return doc
    return _read_json(path)


def stage_candidate(cfg: Any, run_id: str, generation: int,
                    payload: bytes) -> Path:
    path = _run_dir(cfg, run_id) / f"candidate-{generation}.json"
    _atomic_write(path, payload)
    return path


def publish_manifest(path: Path, payload: bytes) -> None:
    """Publish the sealed manifest atomically (temp + replace)."""
    _atomic_write(path, payload)


def write_final(cfg: Any, run_id: str, result: dict[str, Any]) -> None:
    _atomic_write(_run_dir(cfg, run_id) / "final.json", _json_bytes(result))


def read_final(cfg: Any, run_id: str) -> dict[str, Any] | None:
    return _read_json(_run_dir(cfg, run_id) / "final.json")


# ---- finalizer claim ------------------------------------------------------

def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":  # pragma: no cover - exercised on the Windows CI lane
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            return bool(ok) and code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:  # pragma: no cover - POSIX lane
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _claim_path(cfg: Any, run_id: str) -> Path:
    return _run_dir(cfg, run_id) / "close.claim"


def take_close_claim(cfg: Any, run_id: str, token: str) -> bool:
    """Become the one finalizer, or report that a live one already owns it."""
    path = _claim_path(cfg, run_id)
    for _ in range(3):
        payload = _json_bytes(
            {"token": token, "pid": os.getpid(), "heartbeat_at": time.time()}
        )
        if _exclusive_write(path, payload):
            return True
        doc = _read_json(path) or {}
        try:
            heartbeat = float(doc.get("heartbeat_at") or 0)
        except (TypeError, ValueError):
            heartbeat = 0.0
        try:
            pid = int(doc.get("pid") or 0)
        except (TypeError, ValueError):
            pid = 0
        if time.time() - heartbeat < CLAIM_LIVE_S and _pid_alive(pid):
            return False
        stale = path.with_name(f"close.claim.stale.{uuid.uuid4().hex[:8]}")
        try:
            os.replace(path, stale)
        except OSError:
            pass
    return False


def refresh_close_claim(cfg: Any, run_id: str, token: str) -> None:
    path = _claim_path(cfg, run_id)
    doc = _read_json(path) or {}
    if doc.get("token") != token:
        return
    _atomic_write(
        path, _json_bytes({"token": token, "pid": os.getpid(),
                           "heartbeat_at": time.time()})
    )


def claim_is_current(cfg: Any, run_id: str, token: str) -> bool:
    doc = _read_json(_claim_path(cfg, run_id)) or {}
    return doc.get("token") == token


def release_close_claim(cfg: Any, run_id: str, token: str) -> None:
    path = _claim_path(cfg, run_id)
    doc = _read_json(path) or {}
    if doc.get("token") != token:
        return
    try:
        os.unlink(path)
    except OSError:
        pass


class ClaimHeartbeat:
    """Keeps the finalizer claim fresh while the finalizer works."""

    def __init__(self, cfg: Any, run_id: str, token: str) -> None:
        self._cfg = cfg
        self._run_id = run_id
        self._token = token
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._beat, name="evidence-close-claim", daemon=True
        )

    def _beat(self) -> None:
        while not self._stop.wait(CLAIM_HEARTBEAT_S):
            try:
                refresh_close_claim(self._cfg, self._run_id, self._token)
            except Exception:  # noqa: BLE001 - heartbeat is best effort
                return

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)


def wait_for_final(cfg: Any, run_id: str, timeout: float = SEAL_WAIT_S) -> dict[str, Any] | None:
    """Wait for the owning finalizer's result; None on timeout or bare seal."""
    deadline = time.monotonic() + timeout
    while True:
        final = read_final(cfg, run_id)
        if final is not None:
            return final
        if read_seal(cfg, run_id) is not None:
            return None
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.05)


# ---- reading and verifying the bundle -------------------------------------

def _journal_path(run_dir: Path) -> Path:
    return run_dir / "journal.jsonl"


def journal_lines(run_dir: Path) -> list[dict[str, Any]]:
    """Parse the journal; a malformed or undecodable line is an incomplete
    bundle, not a skip."""
    path = _journal_path(run_dir)
    if not path.is_file():
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise Incomplete([f"journal is unreadable or not UTF-8: {exc}"]) from exc
    out: list[dict[str, Any]] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            doc = json.loads(raw)
        except ValueError as exc:
            raise Incomplete([f"journal line {number} is malformed: {exc}"]) from exc
        if not isinstance(doc, dict):
            raise Incomplete([f"journal line {number} is not an object"])
        out.append(doc)
    return out


def scan_run_dir(run_dir: Path) -> dict[str, str]:
    """sha256 of every regular file except the manifest itself.

    Reads through ``Path.read_bytes`` deliberately: an unreadable artifact
    raises and makes the bundle incomplete - it is never skipped.
    """
    entries: dict[str, str] = {}
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(run_dir).as_posix()
        if rel == _MANIFEST_NAME:
            continue
        entries[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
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


def verify_sealed(cfg: Any, run: dict[str, Any]) -> dict[str, Any]:
    """Re-derive a sealed bundle and return the reader's public verdict."""
    run_id = str(run.get("run_id") or "")
    run_dir = Path(str(run.get("run_dir") or ""))
    seal = read_seal(cfg, run_id)
    if seal is None:
        return _verdict(False, run_id, "", ["no committed verifier reference"])
    reasons: list[str] = []
    manifest_path = run_dir / _MANIFEST_NAME
    try:
        manifest_raw = manifest_path.read_bytes()
    except OSError as exc:
        return _verdict(False, run_id, "", [f"manifest is unreadable: {exc}"])
    digest = hashlib.sha256(manifest_raw).hexdigest()
    if digest != str(seal.get("manifest_digest") or ""):
        reasons.append("manifest digest does not match the committed reference")
    try:
        manifest = json.loads(manifest_raw)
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
    except OSError as exc:
        return _verdict(False, run_id, digest,
                        reasons + [f"artifact is unreadable: {exc}"])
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
    reasons.extend(_event_reasons(cfg, run_id, lines))
    verdict = _verdict(not reasons, run_id, digest, reasons)
    verdict["seal_generation"] = int(seal.get("seal_generation") or 0)
    verdict["policy_version"] = str(seal.get("policy_version") or POLICY_VERSION)
    return verdict


def _event_reasons(cfg: Any, run_id: str, lines: list[dict[str, Any]]) -> list[str]:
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
        if eid not in admitted:
            reasons.append(f"journal event {eid} has no admission record")
        recorded = bool(line.get("dispatched"))
        if recorded != (eid in dispatched):
            reasons.append(
                f"dispatch fact for {eid} contradicts the admission record"
            )
        outcome = resolved.get(eid)
        if outcome is None:
            reasons.append(f"journal event {eid} has no outcome record")
        elif str(line.get("outcome")) != str(outcome.get("outcome")):
            reasons.append(f"outcome fact for {eid} contradicts its record")
    duplicates = sorted({e for e in seen if seen.count(e) > 1})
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
    if failed:
        reasons.append(
            f"{len(failed)} journal append failure(s) recorded; the run is "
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
