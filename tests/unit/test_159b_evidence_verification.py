"""Issue #159b acceptance checks: sealed-manifest verification (C4-C7).

Base revision: c8a02568. Written against the issue contract only.

Classes:
  C4 DISCRIMINATING - with an unreadable run artifact, close does not report
                      a complete result.
  C5 DISCRIMINATING - a successful close commits the manifest digest to a
                      verifier store SEPARATE from the run directory before
                      reporting completion. (Reclassified in the CHECK_WRONG
                      wave, PC-1: at base it fails as an ordinary assertion
                      on stop_run's published outputs - no external store -
                      not on a missing symbol.)
  C6 NEW-SURFACE    - a fresh authorized reader (server.hyperv_evidence_run_
                      verify) accepts an intact sealed run and rejects every
                      tampered shape. Genuinely NEW-SURFACE: the symbol
                      hyperv_evidence_run_verify does not exist at base.
  C7 DISCRIMINATING - the finalizer never reports complete when the verifier
                      commit fails, a fresh finalizer retries, commits exactly
                      once, and a later close returns the committed digest.
                      (Reclassified in the CHECK_WRONG wave, PC-1: its base
                      failure is an ordinary assertion on stop_run.)

Surfaces: hyperv_mcp.evidencejournal (start_run / begin / arm / finish /
stop_run) plus the intended fresh-reader surface
``server.hyperv_evidence_run_verify(run_dir: str) -> dict`` returning at least
{ok, verified, run_id, manifest_digest, reasons}. Internal seams used, each
named at its use: install(), pathlib.Path.open for the deterministic
unreadable-file simulation, and the verifier's commit function for the AC7
crash window (discovered by name, see _find_commit_seams).
Host-free: tmp_path only, no PowerShell, no ffmpeg, no network.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import types
import uuid
from pathlib import Path

import pytest

import hyperv_mcp.server as server_module
from hyperv_mcp import evidencejournal as ej
from hyperv_mcp.config import Config


@pytest.fixture(autouse=True)
def _vm_resolve_host_free(monkeypatch):
    """start_run resolves VM names to GUIDs via vmident.resolve (pswindows
    leg). Keep host-free: fixed GUID, as test_evidence_run_start_race does."""
    from types import SimpleNamespace

    from hyperv_mcp import vmident

    monkeypatch.setattr(
        vmident, "resolve",
        lambda cfg, vm_name="", vm_id="": SimpleNamespace(
            id=vm_id or "00000000-0000-0000-0000-000000000001",
            name=vm_name or "test-vm"))


HEX64 = re.compile(r"[0-9a-f]{64}")


def _cfg(tmp_path) -> Config:
    return Config(unrestricted=True, host_write_roots=[str(tmp_path)],
                  state_db_path=str(tmp_path / "state.db"))


@pytest.fixture(autouse=True)
def _seams_and_registry():
    saved = (ej._get_config, ej._is_mutating, ej._screenshot)
    yield
    ej._get_config, ej._is_mutating, ej._screenshot = saved
    with ej._RUNS_LOCK:
        ej._RUNS.clear()


def _install(cfg: Config, shot=None) -> None:
    ej.install(get_config=lambda: cfg,
               is_mutating=lambda name: True,
               screenshot=shot or (lambda *a, **k: {}))


def _shot_factory():
    """Deterministic screenshot seam: writes a real frame file per call."""
    counter = {"n": 0}

    def shot(cfg, *, vm_name="", vm_id="", save_path="", width=1024, height=768):
        counter["n"] += 1
        p = Path(save_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = f"frame-{counter['n']}-{vm_name}".encode()
        p.write_bytes(data)
        return {"frame_hash": hashlib.sha256(data).hexdigest(),
                "saved_path": str(p)}

    return shot


def _journal_lines(run_dir: Path) -> list[dict]:
    p = run_dir / "journal.jsonl"
    if not p.is_file():
        return []
    return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.strip()]


def _manifest(run_dir: Path) -> Path | None:
    """The manifest: preferably the declared manifest.json, else a file whose
    parsed dict document carries >= 2 distinct 64-hex digests (extension-free
    discovery, same convention as #131).

    Manifest-named files are tried FIRST: a one-line journal.jsonl is itself
    valid JSON and carries the pre/post frame hashes, so a plain alphabetical
    scan would misidentify it as the manifest.
    """
    files = [p for p in sorted(run_dir.rglob("*")) if p.is_file()]
    files.sort(key=lambda p: (not p.name.lower().startswith("manifest"), str(p)))
    for p in files:
        try:
            text = p.read_text(encoding="utf-8")
        except OSError:
            continue
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(doc, dict) and len(set(HEX64.findall(text))) >= 2:
            return p
    return None


def _files_outside(root: Path, run_dir: Path) -> list[Path]:
    run_dir = run_dir.resolve()
    return [p for p in sorted(root.rglob("*"))
            if p.is_file() and run_dir not in p.resolve().parents]


def _seal_run(tmp_path: Path, name: str) -> tuple[Path, dict]:
    """Open, journal one mutating call, close. Returns (run_dir, stop result)."""
    run_dir = tmp_path / name
    started = ej.start_run(str(run_dir), ["vm1"])
    assert started.get("ok") is True, started
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    assert tok is not None, "begin() must bind the open run"
    ej.arm(tok)
    ej.finish(tok, {"ok": True, "scancodes_sent": 2})
    stopped = ej.stop_run(started["run_id"])
    return run_dir, stopped


def _walk_keys(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _walk_keys(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_keys(v)


def _set_named_key(obj, name: str, value) -> bool:
    """Set the first key whose lowercase name equals `name`, at any depth."""
    if isinstance(obj, dict):
        for k in obj:
            if str(k).lower() == name:
                obj[k] = value
                return True
        for v in obj.values():
            if _set_named_key(v, name, value):
                return True
    elif isinstance(obj, list):
        for v in obj:
            if _set_named_key(v, name, value):
                return True
    return False


def _named_key_value(obj, name: str):
    """First value under a key whose lowercase name equals `name`, any depth."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() == name:
                return v
            found = _named_key_value(v, name)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = _named_key_value(v, name)
            if found is not None:
                return found
    return None


# ---------------------------------------------------------------------------
# C4 - unreadable artifact is never certified (AC4)
# ---------------------------------------------------------------------------

def test_c4_unreadable_artifact_not_certified(tmp_path, monkeypatch):
    """AC4: the manifest is published only after an independent verifier has
    recomputed EVERY path digest; an unreadable file therefore fails
    verification and no complete result is reported.

    DISCRIMINATING: base's stop_run skips unreadable files (`except OSError:
    continue`) and returns ok=True unconditionally. Seam: Path.read_bytes is
    patched to raise for ONE named file - the deterministic simulation of an
    unreadable artifact; evidencejournal._digest reads through it, so writer
    and verifier alike see the failure.
    """
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir = tmp_path / "unreadable-run"
    started = ej.start_run(str(run_dir), ["vm1"])
    assert started.get("ok") is True, started
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok)
    ej.finish(tok, {"ok": True})

    blocked = run_dir / "artifact.bin"
    blocked.write_bytes(b"evidence-bytes")
    original = Path.open

    def _open(self, *args, **kwargs):
        if self.name == "artifact.bin":
            raise PermissionError(13, "simulated unreadable artifact", str(self))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _open)
    stopped = ej.stop_run(started["run_id"])
    assert stopped.get("ok") is not True, (
        "stop must not report a complete result when a run artifact is "
        f"unreadable (the verifier cannot recompute every path digest); "
        f"got: {stopped!r}")
    assert stopped.get("verified") is not True, (
        f"an unverified close must not claim verified=True; got: {stopped!r}")


# ---------------------------------------------------------------------------
# C5 - verifier store separate from the run directory (AC5)
# ---------------------------------------------------------------------------

def test_c5_manifest_digest_committed_to_separate_store(tmp_path):
    """AC5: on verification success the manifest digest, run id, policy
    version and seal generation are committed to a verifier store SEPARATE
    from the run directory before completion is reported.

    DISCRIMINATING (reclassified, CHECK_WRONG PC-1): at base stop_run only
    writes manifest.json inside the run dir, so the check fails as an
    ordinary assertion on the existing close's outputs - there is no missing
    symbol involved. Discovery is generic: any file outside run_dir whose
    bytes carry the run id AND the published manifest digest (hex or raw).
    When the store is JSON text it must also carry the policy version and
    seal generation fields.
    """
    cfg = _cfg(tmp_path)
    _install(cfg)
    run_dir, stopped = _seal_run(tmp_path, "store-run")
    assert stopped.get("ok") is True, stopped
    run_id = stopped.get("run_id") or ""
    assert run_id
    manifest = run_dir / "manifest.json"
    if not manifest.is_file():
        manifest = _manifest(run_dir)
    assert manifest is not None and manifest.is_file(), (
        "the close must publish the sealed manifest")
    digest = hashlib.sha256(manifest.read_bytes()).hexdigest()

    hits: list[tuple[Path, bytes]] = []
    for p in _files_outside(tmp_path, run_dir):
        data = p.read_bytes()
        if run_id.encode() in data and (digest.encode() in data
                                        or bytes.fromhex(digest) in data):
            hits.append((p, data))
    assert hits, (
        "no verifier store outside the run directory commits the run id and "
        f"manifest digest {digest[:16]}... before completion (run id "
        f"{run_id[:8]}...); scanned: "
        f"{[str(p) for p in _files_outside(tmp_path, run_dir)]}")

    for p, data in hits:
        try:
            doc = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        keys = " ".join(str(k).lower() for k in _walk_keys(doc))
        assert "polic" in keys, (
            f"the verifier store {p.name} must record the policy version; "
            f"keys: {keys[:300]}")
        assert "gen" in keys or "seal" in keys, (
            f"the verifier store {p.name} must record the seal generation; "
            f"keys: {keys[:300]}")


# ---------------------------------------------------------------------------
# C6 - fresh authorized reader accepts intact, rejects tampered (AC6)
# ---------------------------------------------------------------------------

def _restore(run_dir: Path, backup: Path) -> None:
    # Replace CONTENTS but keep the run_dir directory object, so its
    # filesystem root identity is unchanged. rmtree+copytree would recreate
    # the root and change its identity, which the issue-159 root-identity
    # guard then (correctly) refuses; a restart must not look like a
    # replaced root.
    for child in run_dir.iterdir():
        if child.is_dir():
            shutil.rmtree(child)
        else:
            child.unlink()
    shutil.copytree(backup, run_dir, dirs_exist_ok=True)


def _swap_two_digests(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    found = list(dict.fromkeys(HEX64.findall(text)))
    assert len(found) >= 2, f"need two digests to swap in {path}"
    a, b = found[0], found[1]
    text = text.replace(a, "\x00A\x00", 1).replace(b, a, 1).replace("\x00A\x00", b, 1)
    path.write_text(text, encoding="utf-8")


def _missing_event(journal: Path) -> None:
    lines = journal.read_text(encoding="utf-8").splitlines()
    journal.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")


def _duplicate_event(journal: Path) -> None:
    lines = journal.read_text(encoding="utf-8").splitlines()
    journal.write_text("\n".join(lines + [lines[-1]]) + "\n", encoding="utf-8")


def _different_event_id(old: str) -> str:
    if re.fullmatch(r"[0-9a-f]+", old):
        return uuid.uuid4().hex[:len(old)]
    m = re.search(r"\d+", old)
    if m:
        return (old[:m.start()] + str(int(m.group(0)) + 1).zfill(len(m.group(0)))
                + old[m.end():])
    return old + "-mutated"


def _interrupted_seal(manifest: Path) -> None:
    """An interrupted seal: the published manifest is truncated to half its
    bytes."""
    text = manifest.read_text(encoding="utf-8")
    manifest.write_text(text[: len(text) // 2], encoding="utf-8")


def _append_novel_event(journal: Path) -> None:
    """EXTRA novel event id: clone a line and change ONLY its event_id (plus a
    dedicated event sequence field when present) - never run_id, a hash or the
    outcome. The clone is a new line; existing lines stay byte-identical."""
    lines = journal.read_text(encoding="utf-8").splitlines()
    obj = json.loads(lines[-1])
    old = obj.get("event_id")
    assert isinstance(old, str) and old, (
        "the journal line must carry an event_id field for the extra-event "
        f"case; line keys: {sorted(obj)}")
    obj["event_id"] = _different_event_id(old)
    for key in list(obj):
        low = key.lower()
        if ("seq" in low and "run" not in low
                and isinstance(obj[key], int) and not isinstance(obj[key], bool)):
            obj[key] += 1
    lines.append(json.dumps(obj, separators=(",", ":")))
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _substitute_event_id(journal: Path) -> None:
    """EQUAL-TOTAL id substitution: only the event_id field of one line
    changes; every other field stays byte-identical (targeted textual
    replacement of the JSON-encoded id, count unchanged)."""
    lines = journal.read_text(encoding="utf-8").splitlines()
    obj = json.loads(lines[0])
    old = obj.get("event_id")
    assert isinstance(old, str) and old, (
        "the journal line must carry an event_id field for the equal-total "
        f"substitution case; line keys: {sorted(obj)}")
    encoded_old = json.dumps(old)
    assert lines[0].count(encoded_old) == 1, (
        "the event id must occur exactly once on its line so the substitution "
        "touches no other field")
    lines[0] = lines[0].replace(encoded_old,
                               json.dumps(_different_event_id(old)), 1)
    journal.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _mutate_dispatch_fact(journal: Path) -> None:
    """Mutate a dispatch/outcome fact while ids and counts stay the same."""
    text = journal.read_text(encoding="utf-8")
    for old, new in (('"dispatched": true', '"dispatched": false'),
                     ('"outcome": "body"', '"outcome": "refusal"'),
                     ('"dispatched": false', '"dispatched": true')):
        if old in text:
            journal.write_text(text.replace(old, new, 1), encoding="utf-8")
            return
    m = re.search(r"\b(true|false)\b", text)
    assert m, "no dispatch/outcome fact found to mutate"
    new = "false" if m.group(1) == "true" else "true"
    journal.write_text(text[:m.start()] + new + text[m.end():],
                       encoding="utf-8")


def _rename_path(journal: Path) -> None:
    """A path removed/renamed while the manifest is unchanged."""
    journal.rename(journal.with_name("journal-renamed.jsonl"))


def _mutate_artifact_bytes(run_dir: Path) -> None:
    """Artifact bytes mutated while the manifest is unchanged."""
    frames = [p for p in (run_dir / "frames").rglob("*") if p.is_file()]
    target = frames[0] if frames else next(
        p for p in sorted(run_dir.rglob("*"))
        if p.is_file() and not p.name.startswith("manifest"))
    target.write_bytes(target.read_bytes() + b"\x00")


def test_c6_fresh_reader_accepts_intact_rejects_tampered(tmp_path):
    """AC6: a fresh authorized reader accepts a sealed run only when event ids,
    dispatch/outcome facts, exact relative paths and per-path digests match the
    committed reference; it rejects missing/extra/duplicate event ids, equal
    totals with wrong ids, mutated dispatch/outcome facts, swapped digests,
    unreadable files, a rewritten manifest, renamed paths, mutated artifact
    bytes, and an interrupted seal.

    NEW-SURFACE: the intended fresh-reader surface is
    server.hyperv_evidence_run_verify(run_dir: str) -> dict (at least
    {ok, verified, run_id, manifest_digest, reasons}); the symbol does not
    exist at base, so the check fails on the missing attribute.

    Reopen-after-restart: the verifier module and the server module are
    dropped/reloaded before a final verify, so a fresh module instance must
    still accept the intact bundle.

    Foreign-owner case (PC-12) NOT WITNESSABLE and skipped: the intended
    reader surface takes only run_dir - it has no identity input - and the
    base owner identity is None (anonymous/stdio path), so no owner/foreigner
    distinction can be driven through it.
    """
    cfg = _cfg(tmp_path)
    _install(cfg, shot=_shot_factory())
    run_dir, stopped = _seal_run(tmp_path, "sealed-run")
    assert stopped.get("ok") is True, stopped

    # Genuinely fresh PROCESS reopen (PC-8): the production entry point, not a
    # module reload. At base the --verify-evidence flag does not exist and
    # argparse exits 2 - the deterministic ERROR signature.
    env = {k: v for k, v in os.environ.items()
           if k.upper() not in ("HYPERV_MCP_CONFIG", "PYTHONPATH")}
    sub_temp = tmp_path / "sub-temp"
    sub_temp.mkdir()
    repo_root = Path(__file__).resolve().parents[2]
    env.update({
        "PYTHONPATH": str(repo_root / "src"),
        "HYPERV_MCP_STATE_DB": str(tmp_path / "state.db"),
        "LOCALAPPDATA": str(tmp_path),
        "TEMP": str(sub_temp),
        "TMP": str(sub_temp),
    })
    proc = subprocess.run(
        [sys.executable, "-m", "hyperv_mcp.server",
         "--verify-evidence", str(run_dir)],
        env=env, capture_output=True, text=True, timeout=90,
        cwd=str(repo_root))
    assert proc.returncode == 0, (
        "the fresh-process reopen through the production entry point "
        "(`python -m hyperv_mcp.server --verify-evidence`) must succeed on an "
        f"intact sealed run; exit={proc.returncode} "
        f"stderr={proc.stderr[-400:]!r}")
    fresh_doc = json.loads(proc.stdout)
    assert fresh_doc.get("verified") is True, fresh_doc
    sub_digest = fresh_doc.get("manifest_digest")
    assert HEX64.fullmatch(str(sub_digest or "")), (
        f"the fresh process must report the committed digest; got {fresh_doc!r}")

    verify = server_module.hyperv_evidence_run_verify
    good = verify(str(run_dir))
    assert isinstance(good, dict), good
    assert good.get("ok") is True and good.get("verified") is True, (
        f"a fresh reader must accept an intact sealed run; got: {good!r}")
    assert good.get("run_id"), good
    assert HEX64.fullmatch(str(good.get("manifest_digest") or "")), (
        f"the reader must report the committed manifest digest; got: {good!r}")
    assert good.get("manifest_digest") == sub_digest, (
        "the in-process reader and the fresh process must report the SAME "
        f"committed digest; in-process={good.get('manifest_digest')} "
        f"subprocess={sub_digest}")

    manifest = _manifest(run_dir)
    assert manifest is not None
    journal = run_dir / "journal.jsonl"
    assert journal.is_file()
    backup = tmp_path / "sealed-backup"
    shutil.copytree(run_dir, backup)

    def _rewrite_manifest() -> None:
        text = manifest.read_text(encoding="utf-8")
        found = HEX64.findall(text)
        assert found
        manifest.write_text(text.replace(found[0], "0" * 64, 1), encoding="utf-8")

    cases = [
        ("rewritten manifest", _rewrite_manifest),
        ("swapped digests", lambda: _swap_two_digests(manifest)),
        ("missing event id", lambda: _missing_event(journal)),
        ("duplicate event id", lambda: _duplicate_event(journal)),
        ("interrupted seal", lambda: _interrupted_seal(manifest)),
        ("extra novel event id", lambda: _append_novel_event(journal)),
        ("equal-total event-id substitution",
         lambda: _substitute_event_id(journal)),
        ("dispatch/outcome fact mutation",
         lambda: _mutate_dispatch_fact(journal)),
        ("path renamed while manifest unchanged", lambda: _rename_path(journal)),
        ("artifact bytes mutated while manifest unchanged",
         lambda: _mutate_artifact_bytes(run_dir)),
    ]
    try:
        for label, tamper in cases:
            _restore(run_dir, backup)
            tamper()
            out = verify(str(run_dir))
            assert out.get("verified") is not True, (
                f"the fresh reader must reject a sealed run with {label}; "
                f"it accepted it: {out!r}")
            assert out.get("reasons"), (
                f"a rejection ({label}) must explain itself in reasons; "
                f"got: {out!r}")

        # ---- digest-consistent logical tamper legs (PC-8) -------------
        # The same five logical mutations, but the byte-digest chain is
        # repaired afterwards on the declared layout:
        #   manifest.json = {"entries": {posix rel path: sha256}, ...}
        #   runs/<run_id>/seal-<generation>.json = {"manifest_digest": ...}
        # After manifest.entries[journal.jsonl] = sha256(tampered journal) and
        # seal.manifest_digest = sha256(rewritten manifest) every byte check
        # agrees, so ONLY the durable admission/dispatch/outcome witness
        # comparison can reject.
        logical = [
            ("missing event", _missing_event),
            ("extra event", _append_novel_event),
            ("duplicate event", _duplicate_event),
            ("equal-total event-id substitution", _substitute_event_id),
            ("dispatch/outcome fact mutation", _mutate_dispatch_fact),
        ]
        seal_paths = _committed_seals(tmp_path, str(stopped.get("run_id") or ""))
        assert len(seal_paths) == 1, (
            "the declared committed-seal surface must hold one seal for the "
            f"run; got {[str(p) for p in seal_paths]}")
        seal_path = seal_paths[0]
        seal_backup = seal_path.read_bytes()
        try:
            for label, tamper in logical:
                _restore(run_dir, backup)
                seal_path.write_bytes(seal_backup)
                tamper(journal)

                manifest_doc = json.loads(manifest.read_text(encoding="utf-8"))
                entries = manifest_doc.get("entries")
                assert isinstance(entries, dict), (
                    "the declared manifest layout is a JSON object with an "
                    f"'entries' object; got keys {sorted(manifest_doc)}")
                keys = [k for k in entries
                        if str(k).replace("\\", "/").endswith("journal.jsonl")]
                assert len(keys) == 1, (
                    f"expected one journal.jsonl manifest entry; got {keys}")
                entries[keys[0]] = hashlib.sha256(
                    journal.read_bytes()).hexdigest()
                manifest.write_text(json.dumps(manifest_doc), encoding="utf-8")

                seal_doc = json.loads(seal_path.read_text(encoding="utf-8"))
                assert _set_named_key(
                    seal_doc, "manifest_digest",
                    hashlib.sha256(manifest.read_bytes()).hexdigest()), (
                    "the declared committed-seal layout must carry a "
                    f"manifest_digest field; got: {seal_doc!r}")
                seal_path.write_text(json.dumps(seal_doc), encoding="utf-8")

                # the mutated bundle is byte-digest consistent
                now_entries = json.loads(
                    manifest.read_text(encoding="utf-8"))["entries"]
                assert now_entries[keys[0]] == hashlib.sha256(
                    journal.read_bytes()).hexdigest(), (
                    f"{label}: manifest entry must match the tampered journal")
                assert _named_key_value(
                    json.loads(seal_path.read_text(encoding="utf-8")),
                    "manifest_digest") == hashlib.sha256(
                        manifest.read_bytes()).hexdigest(), (
                    f"{label}: seal manifest_digest must match the rewritten "
                    "manifest")

                out = verify(str(run_dir))
                assert out.get("verified") is not True, (
                    f"a DIGEST-CONSISTENT bundle with {label} must still be "
                    "rejected by the durable admission/dispatch/outcome "
                    f"witness comparison; it accepted it: {out!r}")
                assert out.get("reasons"), (
                    f"a rejection ({label}) must explain itself in reasons; "
                    f"got: {out!r}")
        finally:
            seal_path.write_bytes(seal_backup)
            _restore(run_dir, backup)

        # unreadable file: every digest recomputation fails
        _restore(run_dir, backup)
        original = Path.open
        fail = {"on": True}

        def _open(self, *args, **kwargs):
            if fail["on"] and self.name == journal.name:
                raise PermissionError(13, "simulated unreadable", str(self))
            return original(self, *args, **kwargs)

        try:
            Path.open = _open
            out = verify(str(run_dir))
        finally:
            Path.open = original
        assert out.get("verified") is not True, (
            "the fresh reader must reject a sealed run holding an unreadable "
            f"file; it accepted it: {out!r}")
        assert out.get("reasons"), out

        # reopen after restart: a fresh module instance must still accept
        _restore(run_dir, backup)
        _ev_names = [n for n in list(sys.modules)
                     if n == "hyperv_mcp.evidenceverify"
                     or n.startswith("hyperv_mcp.evidenceverify.")]
        _ev_saved = {n: sys.modules[n] for n in _ev_names}
        for name in _ev_names:
            del sys.modules[name]
        importlib.reload(server_module)
        fresh_verify = server_module.hyperv_evidence_run_verify
        fresh = fresh_verify(str(run_dir))
        assert fresh.get("ok") is True and fresh.get("verified") is True, (
            "a fresh module instance (verifier and server reloaded) must "
            f"still accept the intact sealed bundle; got: {fresh!r}")
        assert fresh.get("manifest_digest") == good.get("manifest_digest"), (
            "the reopened reader must report the same committed digest; "
            f"before={good.get('manifest_digest')} after={fresh.get('manifest_digest')}")
        # Put the ORIGINAL verifier modules back so later tests in other files
        # keep the module objects they imported at collection time; the reload
        # above would otherwise leave a fresh evidenceverify that stale
        # references (e.g. monkeypatch.setattr in test_evidence_run_start_race)
        # no longer reach.
        for name in [n for n in list(sys.modules)
                     if n == "hyperv_mcp.evidenceverify"
                     or n.startswith("hyperv_mcp.evidenceverify.")]:
            del sys.modules[name]
        sys.modules.update(_ev_saved)
    finally:
        _restore(run_dir, backup)


# ---------------------------------------------------------------------------
# C7 - explicit commit crash, retry, exactly-once commit (AC7)
# ---------------------------------------------------------------------------

def _verifier_modules():
    """Every module object that may hold the verifier's commit/final callables.

    Includes evidencejournal itself (it may hold a direct reference) and the
    verifier modules REACHABLE FROM IT by attribute (e.g. getattr(ej,
    "evidenceverify")) - not just a fresh import by name. After C6 drops
    hyperv_mcp.evidenceverify from sys.modules and reloads server,
    evidencejournal still holds the OLD module object while a by-name import
    returns a NEW one; patching only the new object would miss the callables
    the code under test really calls. Deduped by module identity (id()).
    """
    mods = [ej]
    for name in ("hyperv_mcp.evidenceverify", "hyperv_mcp.evidence",
                 "hyperv_mcp.manifest", "hyperv_mcp.seal"):
        try:
            mods.append(importlib.import_module(name))
        except ImportError:
            continue
    for name in ("evidenceverify", "evidence", "manifest", "seal"):
        reachable = getattr(ej, name, None)
        if isinstance(reachable, types.ModuleType):
            mods.append(reachable)
    unique = []
    seen: set[int] = set()
    for mod in mods:
        if id(mod) not in seen:
            seen.add(id(mod))
            unique.append(mod)
    return unique


def _find_named_seams(required: str, any_of: tuple[str, ...]):
    """Callables in the verifier namespace whose name carries `required`
    (and one of `any_of` when given), in every namespace they appear in so a
    `from ... import x` alias is covered too."""
    seams = []
    for mod in _verifier_modules():
        for attr in dir(mod):
            if attr.startswith("__"):
                continue
            low = attr.lower()
            if required in low and (not any_of or any(w in low for w in any_of)):
                obj = getattr(mod, attr)
                if callable(obj):
                    seams.append((mod, attr, obj))
    return seams


def _find_commit_seams():
    """The verifier's commit function: commit + seal/verif/store/manifest/
    digest (e.g. evidenceverify.commit_seal)."""
    return _find_named_seams(
        "commit", ("seal", "verif", "store", "manifest", "digest"))


def _find_final_seams():
    """The final-result writer: any callable carrying 'final' (e.g.
    evidenceverify.write_final), patched in every namespace it appears in."""
    return _find_named_seams("final", ())


def _committed_seals(root: Path, run_id: str) -> list[Path]:
    """Committed seal generations on the DECLARED verifier surface:
    runs/<run_id>/seal-<generation>.json.

    Staged candidates (runs/<run_id>/candidate-*.json) and any other external
    file that merely mentions the run id are deliberately NOT counted.
    """
    return [p for p in root.rglob("seal-*.json")
            if p.is_file() and run_id in p.parts]


def test_c7_finalizer_retry_commits_exactly_once(tmp_path, monkeypatch):
    """AC7: a finalizer that stops after staging but before the verifier commit
    is retried by a fresh finalizer, which repeats verification against the
    original admission record and commits exactly once; when the commit
    succeeded but its acknowledgement was lost, the retry returns the already
    committed digest.

    DISCRIMINATING (reclassified, CHECK_WRONG PC-1): the base failure is an
    ordinary assertion on stop_run (it reports ok=True even when a digest
    cannot be recomputed), not a missing symbol.

    Crash seams (PC-9): (1) after a successful staging, the verifier commit
    function is made to raise once (_find_commit_seams: commit + seal/verif/
    store/manifest/digest, e.g. evidenceverify.commit_seal); (2) after the
    commit succeeded, the final-result writer is made to raise once
    (_find_final_seams: any callable carrying 'final', e.g.
    evidenceverify.write_final) - the lost-acknowledgement window. Both are
    patched in every namespace they appear in, so a `from ... import x` alias
    is covered too. Committed seal generations are counted ONLY on the
    declared committed-seal surface runs/<run_id>/seal-<generation>.json;
    staged candidate-*.json files are not counted.
    """
    cfg = _cfg(tmp_path)
    _install(cfg)

    # Leg 1 (existing surface): a failed verification is not a complete close.
    run_dir = tmp_path / "retry-run"
    started = ej.start_run(str(run_dir), ["vm1"])
    assert started.get("ok") is True, started
    run_id = started["run_id"]
    tok = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok)
    ej.finish(tok, {"ok": True})
    blocked = run_dir / "artifact.bin"
    blocked.write_bytes(b"evidence-bytes")

    original = Path.open
    fail = {"on": True}

    def _open(self, *args, **kwargs):
        if fail["on"] and self.name == "artifact.bin":
            raise PermissionError(13, "simulated unreadable artifact", str(self))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _open)
    first = ej.stop_run(run_id)
    fail["on"] = False
    assert first.get("ok") is not True, (
        "the finalizer must not commit or report complete when verification "
        f"fails; got: {first!r}")

    # Leg 2 (PC-9): explicit crash after staging, before the commit.
    seams = _find_commit_seams()
    assert seams, (
        "no verifier commit seam found to crash (searched evidencejournal and "
        "evidenceverify for a callable whose name carries commit + "
        "seal/verif/store/manifest/digest); the AC7 crash window cannot be "
        "exercised")
    crashed = {"n": 0}
    patched = []
    for mod, attr, original_seam in seams:
        def _crash_once(*a, _orig=original_seam, **k):
            if crashed["n"] == 0:
                crashed["n"] += 1
                raise OSError("simulated crash after staging, before commit")
            return _orig(*a, **k)

        monkeypatch.setattr(mod, attr, _crash_once)
        patched.append((mod, attr, original_seam))

    crash_dir = tmp_path / "crash-run"
    started2 = ej.start_run(str(crash_dir), ["vm1"])
    assert started2.get("ok") is True, started2
    run2 = started2["run_id"]
    tok2 = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok2)
    ej.finish(tok2, {"ok": True})

    crashed_out = ej.stop_run(run2)
    assert crashed_out.get("ok") is not True, (
        "no complete result may be reported when the verifier commit crashes; "
        f"got: {crashed_out!r}")
    assert crashed["n"] == 1, (
        f"the crash seam must fire exactly once; fired {crashed['n']} times")
    assert len(_committed_seals(tmp_path, run2)) == 0, (
        "no final seal may be committed after the crash; committed records: "
        f"{[str(p) for p in _committed_seals(tmp_path, run2)]}")

    for mod, attr, original_seam in patched:
        monkeypatch.setattr(mod, attr, original_seam)
    retried = ej.stop_run(run2)
    assert retried.get("ok") is True, (
        "a fresh finalizer must repeat verification against the original "
        f"admission record and commit; got: {retried!r}")
    manifest2 = _manifest(crash_dir) or (crash_dir / "manifest.json")
    digest = (retried.get("manifest_digest")
              or hashlib.sha256(manifest2.read_bytes()).hexdigest())
    assert len(_committed_seals(tmp_path, run2)) == 1, (
        "exactly one committed seal generation expected after the retry; got "
        f"{[str(p) for p in _committed_seals(tmp_path, run2)]}")

    again = ej.stop_run(run2)
    assert again.get("ok") is True, (
        "when the commit succeeded but its acknowledgement was lost, the "
        f"retry must return the committed result; got: {again!r}")
    assert (again.get("manifest_digest") or digest) == digest, (
        "the retry must return the ALREADY committed digest; "
        f"committed={digest} retry={again.get('manifest_digest')}")
    assert len(_committed_seals(tmp_path, run2)) == 1, (
        "a later close must not commit a second seal generation; got "
        f"{[str(p) for p in _committed_seals(tmp_path, run2)]}")

    # Leg 3 (PC-9): the commit succeeded but its acknowledgement was lost.
    final_seams = _find_final_seams()
    assert final_seams, (
        "no final-result writer seam found to crash (searched the verifier "
        "namespace for a callable whose name carries 'final', e.g. "
        "write_final); the lost-ack window cannot be exercised")
    lost = {"n": 0}
    patched_final = []
    for mod, attr, original_final in final_seams:
        def _lose_ack(*a, _orig=original_final, **k):
            if lost["n"] == 0:
                lost["n"] += 1
                raise OSError("simulated lost acknowledgement after commit")
            return _orig(*a, **k)

        monkeypatch.setattr(mod, attr, _lose_ack)
        patched_final.append((mod, attr, original_final))

    ack_dir = tmp_path / "lost-ack-run"
    started3 = ej.start_run(str(ack_dir), ["vm1"])
    assert started3.get("ok") is True, started3
    run3 = started3["run_id"]
    tok3 = ej.begin("hyperv_console_press_key", {"vm_name": "vm1", "key": "enter"})
    ej.arm(tok3)
    ej.finish(tok3, {"ok": True})

    try:
        lost_out = ej.stop_run(run3)
    except Exception as exc:
        lost_out = {"ok": False, "error": f"stop raised: {exc!r}"}
    assert lost_out.get("ok") is not True, (
        "no complete result may be reported when the acknowledgement is lost "
        f"after the commit; got: {lost_out!r}")
    assert lost["n"] == 1, (
        f"the lost-ack seam must fire exactly once; fired {lost['n']} times")
    seals = _committed_seals(tmp_path, run3)
    assert len(seals) == 1, (
        "the seal commit itself must have succeeded before the lost ack; "
        f"committed seals: {[str(p) for p in seals]}")

    for mod, attr, original_final in patched_final:
        monkeypatch.setattr(mod, attr, original_final)
    retried3 = ej.stop_run(run3)
    assert retried3.get("ok") is True, (
        "a retry after the lost acknowledgement must return the committed "
        f"result; got: {retried3!r}")
    digest3 = retried3.get("manifest_digest")
    assert HEX64.fullmatch(str(digest3 or "")), (
        "the retry must return the real committed 64-hex manifest digest, "
        f"not a local fallback; got: {digest3!r}")
    seals = _committed_seals(tmp_path, run3)
    assert len(seals) == 1, (
        "exactly one committed seal generation must exist after the retry; "
        f"got: {[str(p) for p in seals]}")
    assert digest3 in seals[0].read_text(encoding="utf-8"), (
        "the returned digest must be the digest recorded in the committed seal")
