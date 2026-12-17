"""Drift inventory generator for the frozen-checkpoint regime (issue #119).

Walks every local trace under .agents/issue-traces/, runs the vendored
verify-checkpoint per trace, and renders docs/issue-trace-drift-inventory.md.

Modes:
  --snapshot  capture the CURRENT state as the durable artifact: dynamic
              section + a static Discovery snapshot section (verbatim
              verify-checkpoint output of every drifted trace). Run once,
              at the state you want recorded.
  --check     regenerate the dynamic section in memory and compare it
              against the docs copy; exit 1 + diff when stale. The gate
              command documented in docs/rebaseline-runbook.md. The gate
              also fails when any OTHER (non-self-referential) frozen pair
              is genuinely CHANGED at the live tree, even when the docs
              copy already matches the regeneration — a real drift is a
              failure, not an up-to-date record of one (issue #143 AC2).
  (no flag)   regenerate the docs file in place, preserving its static
              Discovery snapshot section.

The dynamic section is deterministic from the live tree; the Discovery
snapshot is static text recorded once, so the record of what the inventory
FOUND survives the repair itself.

Self-reference safety (issue #143): a trace whose manifest pins the
inventory document itself (63-66-119-collated's C8 pair) would otherwise
make every regeneration change the very hash the gate compares against —
the quine that forced the regenerate -> re-AMEND -> regenerate ritual and
the --no-verify pre-push bypass. Such pairs are EXCLUDED from the gate
verdict AND from the rendered counts (their OK/CHANGED lines move with the
document's own bytes) and reported in their own labelled section. The
section lists each pair by trace and check id only and renders NO hash or
verdict at all — ANY document-derived value (a blob id, a comparison)
moves with the document's own bytes and would re-open the quine; the
census text is therefore
regeneration-stable by construction and two consecutive `--check` runs
agree. The pair stays visible (issue #143 AC3); re-anchoring is the next
re-baseline wave's bookkeeping, never a gate failure.

Amend guard + trace ledger (issue #148, plan F4/F7): when
docs/amend-guard-baseline.json exists (the guard's activation switch),
_collect() also runs scripts/verify_amend_verbatim.py per manifest —
guard exit 1 (post-watermark argv corruption) fails --check and
regeneration; exit 2 (semantic amendments) is disclosed on stderr only.
docs/issue-trace-ledger.md registers every slug ever rendered: a
regeneration appends new slugs (first-rendered commit, status active),
and an active ledger slug no longer rendered is reported as
`MISSING <slug>` on stderr and fails --check. Guard and ledger results
are exit-code/stderr-only and are never rendered into the document
(quine safety), so consecutive regenerations stay byte-stable.
"""

from __future__ import annotations

import argparse
import datetime
import difflib
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
TRACES = REPO / ".agents" / "issue-traces"
DOCS = REPO / "docs" / "issue-trace-drift-inventory.md"
REPRO = ".agents/skills/issue-tracer/scripts/repro-check.sh"

BEGIN = "<!-- regenerated-state-begin -->"
END = "<!-- regenerated-state-end -->"
DISCOVERY_HEADING = "## Discovery snapshot"
SELF_PATH = "docs/issue-trace-drift-inventory.md"
LEDGER_BEGIN = "<!-- ledger-rows-begin -->"
LEDGER_END = "<!-- ledger-rows-end -->"

_LEDGER_SKELETON = (
    "# Issue-trace ledger\n"
    "\n"
    "Append-only register of every trace slug ever rendered into\n"
    "docs/issue-trace-drift-inventory.md (issue #148, plan F7). Machine rows\n"
    "live between the markers, one per slug:\n"
    "\n"
    "- <slug> | <active|retired> | <first-rendered commit> | <retirement date+reason or ->\n"
    "\n"
    "Regeneration (python scripts/gen_trace_drift_inventory.py) appends newly\n"
    "rendered slugs automatically; retiring a trace — flip its row to\n"
    "`retired` with a date and reason — is the only manual edit. The ledger\n"
    "carries no inventory-derived value (no blobs, counts, or verdicts), so\n"
    "it adds no self-referential hash surface to the inventory document.\n"
    "\n"
    f"{LEDGER_BEGIN}\n"
    f"{LEDGER_END}\n"
)


def _verifier() -> str:
    """Pick the repro-check.sh that can read every local manifest.

    The checkpoint manifests carry v1 or v2 headers depending on the tool
    generation that last appended to them; the vendored 3.0.0 verifier
    rejects v2 outright, which would render every appended-since trace as a
    blind "0 / 0 / exit 2" census row (issue #148 review: the AMEND waves
    upgraded nine manifests to v2 and hid their drift from the gate). The
    user-level 3.0.3 verifier reads both; the vendored path is the fallback
    where no user-level copy exists (a CI-like checkout has no local
    manifests to verify at all, so the fallback never decides anything).
    """
    user_level = Path.home() / ".zcode" / "skills" / "issue-tracer" / "scripts" / "repro-check.sh"
    if user_level.exists():
        return str(user_level)
    return REPRO


def _verify(slug: str) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            [r"C:\Program Files\Git\bin\bash.exe", _verifier(), "verify-checkpoint", "--slug", slug],
            cwd=REPO, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        # A hung verifier fails the gate closed (a nonzero exit with a
        # diagnostic), never as a silent 0/0 row.
        return 1, "verify-checkpoint timed out after 120s"
    return proc.returncode, proc.stdout + proc.stderr


def _tail(text: str, limit: int = 400) -> str:
    """Bounded single-line tail of a guard transcript for the stderr /
    exit-code disclosure lines."""
    flat = " ".join((text or "").split())
    return flat[-limit:] if len(flat) > limit else flat


def _guard(manifest: Path) -> tuple[str | None, str | None]:
    """Run the amend-verbatim guard on one manifest (issue #148, plan F4).
    Returns (fail_tail, warn_tail); at most one is set. Exit 3 (usage/shape
    error) would be a real bug in the wiring — it is surfaced as a failure,
    never silently skipped."""
    try:
        proc = subprocess.run(
            [sys.executable,
             str(REPO / "scripts" / "verify_amend_verbatim.py"),
             str(manifest), "--repo-root", str(REPO)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=60,
        )
    except subprocess.TimeoutExpired:
        # A hung guard fails the gate closed (like a hang), never skipped.
        return "guard timed out after 60s", None
    except OSError as exc:
        return f"guard did not run: {exc}", None
    if proc.returncode == 0:
        return None, None
    transcript = _tail((proc.stdout or "") + (proc.stderr or ""))
    if proc.returncode == 2:
        return None, transcript or "guard warned with no output"
    # 1 = post-watermark argv corruption; anything else (including the
    # usage-error 3) means the guard invocation itself is broken: both
    # fail the inventory run.
    return transcript or f"guard exited {proc.returncode}", None


def _ledger_file() -> Path:
    # Resolved from REPO at call time: tests repoint REPO at a sandbox.
    return REPO / "docs" / "issue-trace-ledger.md"


def _ledger_tracked() -> bool:
    """True iff the ledger is committed in HEAD. A HEAD-present ledger that
    is missing from the working tree — a staged `git rm` OR an unstaged
    deletion — is a deletion to fail closed on, not a fresh sandbox: only a
    ledger never committed (a fresh sandbox / non-git tmp root) bootstraps
    from the skeleton. The check is HEAD-based (git cat-file -e), not
    index-based (git ls-files), so a staged deletion is still 'tracked' and
    refused — otherwise `git rm` the ledger, delete the trace store, and
    regenerate would rebuild a skeleton ledger and launder the deletion."""
    try:
        rel = _ledger_file().relative_to(REPO).as_posix()
        return subprocess.run(
            ["git", "cat-file", "-e", f"HEAD:{rel}"],
            cwd=REPO, capture_output=True, text=True, timeout=30).returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def _ledger_rows(text: str) -> list[list[str]]:
    """Parsed machine rows between the ledger markers: columns are
    [slug, status, first-rendered commit, retirement]. Non-machine lines
    inside the markers are ignored (and preserved untouched by appends)."""
    try:
        section = text.split(LEDGER_BEGIN, 1)[1].split(LEDGER_END, 1)[0]
    except IndexError:
        return []
    rows = []
    for line in section.splitlines():
        if not line.startswith("- "):
            continue
        cols = [c.strip() for c in line[2:].split("|")]
        if len(cols) >= 2:
            rows.append(cols)
    return rows


def _doc_slugs(text: str) -> set[str]:
    """Slugs rendered in the census table of a document (between the
    regenerated-state markers)."""
    try:
        section = text.split(BEGIN, 1)[1].split(END, 1)[0]
    except IndexError:
        return set()
    slugs = set()
    for line in section.splitlines():
        if not line.startswith("| ") or line.startswith("|---"):
            continue
        cols = [c.strip() for c in line.split("|")]
        if len(cols) >= 2 and cols[1] and cols[1] != "trace":
            slugs.add(cols[1])
    return slugs


_LEDGER_REF_PATH = "docs/issue-trace-ledger.md"
_LEDGER_HISTORY_COMMIT_CAP = 300


def _committed_ledger_slugs() -> tuple[set[str] | None, str | None]:
    """The durable deletion witness: the UNION of every slug ever present in
    a committed version of the ledger (issue #180 review R1, rounds 2-5).

    The witness is ALWAYS the complete bounded history union — there is no
    single-ref fast path (review R1, round 5: origin/main alone is NOT a
    superset of locally committed history; a slug added locally and deleted
    in a later local commit would be invisible to it). A slug deleted in
    commit N still appears in the ledger at N-1, so the union over ALL
    committed versions names it forever — a necessarily-predating reference
    for any deletion, uncommitted or committed, upstream or not.

    Per-commit lookups are CLASSIFIED (review R4, round 5): a listed commit
    that verifiably lacks the ledger path (a deletion commit — `git
    cat-file -e` fails on it) contributes nothing BY VERIFICATION; any other
    failure (git error, or a blob cat-file says exists but show cannot read)
    is an OPERATIONAL failure and the caller fails closed — a failed read
    can never silently shrink the witness.

    Returns (slugs, None) when the witness is available; (None, None) when
    the environment is verifiably history-free for the ledger — REPO is not
    a git repository at all (the #148 C12 sandbox shape), or the ledger was
    never committed (nothing historical to launder, and the working-tree
    checks govern); and (None, reason) on an OPERATIONAL failure — git
    unresolvable while .git exists, subprocess errors, or a ledger history
    too deep to walk. The caller fails closed on an operational failure
    (review R4) and skips with a loud stdout WARN only in the verifiably
    history-free cases. Anchored to REPO (the tree under test), not to any
    repointed docs path."""
    import subprocess

    if not (REPO / ".git").exists():
        return None, None  # not a git repository at all: the C12 sandbox shape
    try:
        def _git(args):
            return subprocess.run(
                ["git", "-C", str(REPO)] + args, capture_output=True,
                text=True, encoding="utf-8", errors="replace", timeout=30)

        # Shallow-clone completeness verification (post-publication review
        # R1: a shallow repository returns successful TRUNCATED history, so
        # the union can silently miss pre-boundary ledger versions). When
        # the repository is shallow, EVERY shallow-boundary commit must be
        # verified against the visible walk: a boundary that is a
        # DESCENDANT of any visible ledger commit truncates that commit's
        # ancestry and FAILS CLOSED; disconnected or older boundaries leave
        # the ledger's line intact and the witness is verified complete.
        shallow_probe = _git(["rev-parse", "--is-shallow-repository"])
        if shallow_probe.returncode != 0:
            return None, ("git rev-parse --is-shallow-repository failed: "
                          + (shallow_probe.stderr or "").strip()[:200])
        common_dir = _git(["rev-parse", "--path-format=absolute",
                           "--git-common-dir"])
        boundaries: list[str] = []
        if (shallow_probe.stdout.strip() == "true"
                and common_dir.returncode == 0):
            shallow_file = Path(common_dir.stdout.strip()) / "shallow"
            if shallow_file.exists():
                boundaries = [line.strip() for line in
                              shallow_file.read_text(encoding="utf-8",
                                                     errors="replace").splitlines()
                              if line.strip()]

        # The walk unions --all (every named ref) AND HEAD's own ancestry —
        # a detached HEAD can carry commits unreachable from named refs
        # (review R1, round 6), and a ledger version confined to that
        # history must contribute to the witness too.
        hashes_all = _git(["log", "--all", "--format=%H", "--", _LEDGER_REF_PATH])
        if hashes_all.returncode != 0:
            return None, ("git log --all failed while .git exists: "
                          + (hashes_all.stderr or "").strip()[:200])
        hashes_head = _git(["log", "HEAD", "--format=%H", "--", _LEDGER_REF_PATH])
        if hashes_head.returncode != 0:
            # A repository with .git but no commit yet: HEAD has no ancestry.
            # Everything else is an operational failure.
            if "does not have any commits yet" not in (hashes_head.stderr or ""):
                return None, ("git log HEAD failed while .git exists: "
                              + (hashes_head.stderr or "").strip()[:200])
        seen: set[str] = set()
        commits: list[str] = []
        for line in (*hashes_all.stdout.splitlines(),
                     *hashes_head.stdout.splitlines()):
            commit = line.strip()
            if commit and commit not in seen:
                seen.add(commit)
                commits.append(commit)
        if not commits:
            return None, None  # the ledger was never committed anywhere
        if len(commits) > _LEDGER_HISTORY_COMMIT_CAP:
            return None, (f"the ledger history spans {len(commits)} commits "
                          f"(cap {_LEDGER_HISTORY_COMMIT_CAP}) — walking it "
                          f"is refused; inspect the repository manually")
        slugs: set[str] = set()
        for commit in commits:
            # Verified absence is decided by ls-tree, not by cat-file's
            # catch-all nonzero (review R4, round 6): ls-tree exits 0 with
            # EMPTY output when the commit's tree verifiably lacks the path
            # (a ledger-deletion commit); any nonzero exit is an
            # operational failure that must fail closed, never shrink the
            # witness.
            listing = _git(["ls-tree", commit, "--", _LEDGER_REF_PATH])
            if listing.returncode != 0:
                return None, (f"git ls-tree failed for {commit[:12]} while "
                              f".git exists: "
                              + (listing.stderr or "").strip()[:200])
            if not listing.stdout.strip():
                continue  # VERIFIED absence: the commit deleted the ledger
            proc = _git(["show", f"{commit}:{_LEDGER_REF_PATH}"])
            if proc.returncode != 0:
                return None, (f"the committed ledger at {commit[:12]} exists "
                              f"(ls-tree) but cannot be read — "
                              f"operational failure")
            slugs |= {r[0] for r in _ledger_rows(proc.stdout)}
        if not slugs:
            return None, None  # committed versions carried no parseable rows
        # Post-walk shallow verification: every boundary must not truncate
        # any visible ledger commit's ancestry (review R1, post-publication
        # round 1). `git merge-base --is-ancestor <visible commit> <boundary>`
        # is true exactly when the boundary is a DESCENDANT of that commit —
        # i.e. the boundary sits INSIDE the ledger's committed life and the
        # walk's stop there hides older versions → FAIL CLOSED. Boundaries
        # that are ancestors of, or disconnected from, every visible ledger
        # commit leave the walk's coverage verified complete.
        for boundary in boundaries:
            for commit in commits:
                probe = _git(["merge-base", "--is-ancestor", commit, boundary])
                if probe.returncode == 0:
                    return None, (f"the repository history is SHALLOW and the "
                                  f"boundary {boundary[:12]} truncates the "
                                  f"committed ledger's history below visible "
                                  f"commit {commit[:12]} — the deletion "
                                  f"witness cannot be verified; unshallow "
                                  f"the repository (git fetch --unshallow) "
                                  f"before gating")
        return slugs, None
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"git is unresolvable or failed while .git exists: {type(exc).__name__}"


def _manifest_self_pairs(manifest: Path) -> list[dict]:
    """Effective (check-id -> frozen blob) pairs whose pinned path is the
    inventory document itself, from one checkpoint manifest. The manifest
    is tab-separated; the last row per check-id wins (the AMEND-path rule
    verify-checkpoint itself applies)."""
    effective: dict[str, str] = {}
    try:
        lines = manifest.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    for line in lines:
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) < 6 or parts[2] != SELF_PATH:
            continue
        effective[parts[5]] = parts[3]
    return [{"check": k, "blob": v} for k, v in sorted(effective.items())]


def _collect() -> list[dict]:
    rows = []
    manifests = sorted(TRACES.glob("*/repro/checkpoint.manifest"))
    if not manifests:
        print(
            "FAIL: no local checkpoint manifests under .agents/issue-traces/ "
            "(git-ignored state; the gate cannot run from a clean checkout) — "
            "run on the maintainer host that holds the local traces",
            file=sys.stderr,
        )
        raise SystemExit(2)
    # The amend-verbatim guard activates only when the committed baseline
    # watermark exists (plan F4 ordering: the activation commit lands
    # docs/amend-guard-baseline.json and switches the generator on in the
    # same wave). Without it the legacy pre-guard AMEND rows would be
    # evaluated strict from row 1 and the gate could never go green.
    guard_active = (REPO / "docs" / "amend-guard-baseline.json").exists()
    for manifest in manifests:
        slug = manifest.parent.parent.name
        code, out = _verify(slug)
        lines = out.splitlines()
        changed_lines = [line for line in lines if line.startswith("CHANGED ")]
        # The self-referential pairs (rows pinning the inventory document)
        # are excluded from the gate verdict AND from the rendered counts
        # (issue #143): a CHANGED *or* OK line naming that path varies with
        # the document's own bytes, so even the OK count is quine-affected.
        # Classify by the parsed PATH FIELD (verify-checkpoint prints
        # 'CHANGED <path> <frozen> <actual> (<check>)'), not substring
        # membership — a future pinned path merely CONTAINING the doc path
        # must not be silently excluded (PR-144 review RISK-02).
        def _line_path(line: str) -> str:
            return line.split()[1] if len(line.split()) >= 2 else ""

        self_changed = [line for line in changed_lines if _line_path(line) == SELF_PATH]
        gate_changed = [line for line in changed_lines if _line_path(line) != SELF_PATH]
        gate_ok = sum(
            1 for line in lines
            if line.startswith("OK ") and _line_path(line) != SELF_PATH
        )
        row = {
            "slug": slug, "code": code,
            "pairs": gate_ok + len(gate_changed),
            "ok": gate_ok, "changed": len(gate_changed),
            "self_pairs": _manifest_self_pairs(manifest),
            "self_changed": self_changed,
            "gate_changed": gate_changed,
            "changed_lines": changed_lines,
        }
        if guard_active:
            row["guard_fail"], row["guard_warn"] = _guard(manifest)
        rows.append(row)
    return rows


def _dynamic(rows: list[dict]) -> str:
    lines = [
        BEGIN, "",
        "Live verify-checkpoint state of every local trace (regenerate with",
        "`python scripts/gen_trace_drift_inventory.py`; gate with `--check`; runbook:",
        "docs/rebaseline-runbook.md). Self-referential pairs (traces whose",
        "manifest pins this document itself) are excluded from the gate and",
        "reported below (issue #143).",
        "",
        "| trace | pairs | OK | CHANGED | verify-checkpoint |",
        "|---|---:|---:|---:|---|",
    ]
    for row in rows:
        # A nonzero verify-checkpoint exit with no CHANGED line is a broken
        # leg (missing manifest, invalid check id -> exit 2), not a clean
        # trace: surface the exit instead of rendering "clean" (reviewer R8).
        # The cell must be IDENTICAL whether the excluded self pair reads OK
        # or CHANGED (final-critic round-2 finding: the exit code includes
        # the self pair's own result, so a re-anchored doc flip-flopped
        # between two renderings forever). A trace whose only divergence is
        # the excluded pair renders clean; a broken leg (nonzero exit, no
        # gate CHANGED, no self divergence) still renders its exit (the R8
        # anti-laundering pin holds).
        gate_state = (
            "clean"
            if not row["gate_changed"] and (row["code"] == 0 or row["self_changed"])
            else f"exit {row['code']}"
        )
        lines.append(f"| {row['slug']} | {row['pairs']} | {row['ok']} | {len(row['gate_changed'])} | {gate_state} |")
    lines += [
        "",
        "## Self-referential pairs (excluded from the gate, issue #143)",
        "",
        "Pairs whose frozen path is this document itself. No hash or",
        "verdict is rendered at all: any document-derived value (a blob id,",
        "a comparison) moves with the document's own bytes and re-opens the",
        "quine (final-critic finding 4, twice over). The frozen blob lives",
        "in the trace's manifest; re-anchoring is the next re-baseline",
        "wave's bookkeeping and is never a gate failure.",
        "",
    ]
    self_rows = [(row, pair) for row in rows for pair in row["self_pairs"]]
    if not self_rows:
        lines.append("None — no trace pins the inventory document itself.")
    for row, pair in self_rows:
        lines.append(
            f"- `{row['slug']}` {pair['check']} (informational; excluded from the gate)"
        )
    lines += ["", "## Drift detail (CHANGED pairs)", ""]
    drifted = [row for row in rows if row["gate_changed"]]
    if not drifted:
        lines.append("None — every gate-relevant frozen pair verifies OK at the current tree.")
    for row in drifted:
        lines += [f"### {row['slug']} (exit {row['code']})", ""]
        lines += [f"- `{line}`" for line in row["gate_changed"]]
        lines.append("")
    lines += [END, ""]
    return "\n".join(lines)


def _static_of(text: str) -> str:
    start = text.find(DISCOVERY_HEADING)
    return text[start:] if start != -1 else ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", action="store_true",
                        help="capture current state as the durable artifact (run once, pre-repair)")
    parser.add_argument("--force", action="store_true",
                        help="allow --snapshot to replace an existing Discovery snapshot")
    parser.add_argument("--check", action="store_true",
                        help="compare regeneration against the docs copy; exit 1 on drift")
    args = parser.parse_args()

    rows = _collect()
    dynamic = _dynamic(rows)

    if args.snapshot:
        if DOCS.exists() and _static_of(DOCS.read_text(encoding="utf-8")) and not args.force:
            print("FAIL: docs copy already carries a Discovery snapshot; --snapshot would "
                  "replace the recorded audit trail. Use --force only to intentionally "
                  "re-record it.", file=sys.stderr)
            return 1
        try:
            base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO,
                                  capture_output=True, text=True, encoding="utf-8",
                                  timeout=30).stdout.strip()
        except subprocess.TimeoutExpired:
            # Fail closed: a hung git lookup must not record a snapshot with
            # an empty base — the audit trail would carry an unresolvable
            # identity and the failure would surface as silent drift later.
            print("FAIL: git rev-parse HEAD timed out after 30s — "
                  "the local git state is broken; restore it before --snapshot")
            return 1
        parts = [
            "# Issue-trace checkpoint inventory",
            "",
            dynamic.rstrip("\n"), "",
        ]
        drifted = [row for row in rows if row["gate_changed"]]
        if drifted:
            parts.append(f"{DISCOVERY_HEADING} (recorded {datetime.date.today().isoformat()}, base {base})")
            parts.append("")
            parts.append("Verbatim verify-checkpoint output per drifted trace at the recorded state.")
            parts.append("")
            for row in drifted:
                parts += [f"### {row['slug']}", "", "```", ""]
                code, out = _verify(row["slug"])
                parts += [out.rstrip("\n"), "```", ""]
        DOCS.write_text("\n".join(parts), encoding="utf-8", newline="\n")
        print(f"wrote {DOCS.relative_to(REPO)}")
        return 0

    if args.check:
        if not DOCS.exists():
            # Blocking summaries ride stdout: the host pre-push hook discards
            # stderr, so the operator-facing line must not live there.
            print(f"FAIL: {DOCS.relative_to(REPO)} missing — run --snapshot to record the inventory")
            return 1
        # Guard failures fail the gate (plan F4 wiring): post-watermark argv
        # corruption in any walked manifest is disclosed per trace and fails
        # --check even when the document itself is current. Warnings (the
        # sanctioned semantic-amendment tier) are stderr-disclosed only.
        for row in rows:
            if row.get("guard_warn"):
                print(f"GUARD WARN {row['slug']}: {row['guard_warn']}", file=sys.stderr)
        guard_failed = [row for row in rows if row.get("guard_fail")]
        if guard_failed:
            for row in guard_failed:
                print(f"GUARD FAIL {row['slug']}: {row['guard_fail']}", file=sys.stderr)
            print("FAIL: amend-guard corruption — repair the manifest with the "
                  "per-pair AMEND procedure in docs/rebaseline-runbook.md")
            return 1
        # Deletion-laundering guard (plan F7): a ledger-active slug that is
        # no longer rendered in the census is a deleted trace — after the
        # deletion both the store and the document lack the slug, so the
        # census alone cannot see it; only the committed ledger can. This
        # check runs BEFORE the drift/broken-leg returns so a deleted or
        # marker-less ledger fails the gate even while the pre-existing
        # cascade is pending (closeout critic: the check was unreachable
        # behind the drift return). Stderr + exit code only, never rendered
        # into the document (quine safety).
        existing = DOCS.read_text(encoding="utf-8")
        ledger = _ledger_file()
        ledger_text = ledger.read_text(encoding="utf-8") if ledger.exists() else ""
        # Fail closed: a ledger that is missing or marker-less is a DELETED
        # ledger, not an empty one — with an empty one the deletion-laundering
        # guard would see no active rows and let every ledger-active trace
        # silently pass as rendered. The host pre-push hook discards stderr,
        # so this disclosure rides stdout and --check exit 1 blocks the push.
        if not ledger.exists() or LEDGER_BEGIN not in ledger_text \
                or LEDGER_END not in ledger_text:
            print("FAIL: docs/issue-trace-ledger.md missing or malformed "
                  "(no ledger-rows markers) — restore it from git history")
            return 1
        active = {r[0] for r in _ledger_rows(ledger_text) if r[1] == "active"}
        all_ledger = {r[0] for r in _ledger_rows(ledger_text)}
        missing = sorted(active - _doc_slugs(existing))
        deleted = sorted(_doc_slugs(existing) - all_ledger)
        for slug in missing:
            print(f"MISSING {slug}", file=sys.stderr)
        for slug in deleted:
            print(f"DELETED {slug}", file=sys.stderr)
        if missing or deleted:
            parts = []
            if missing:
                parts.append("ledger-active traces missing from the rendered inventory")
            if deleted:
                parts.append("ledger rows deleted from the register")
            print("FAIL: " + " — ".join(parts) + " — "
                  "restore the trace store, retire the ledger row, or "
                  "restore the deleted ledger row in "
                  "docs/issue-trace-ledger.md")
            return 1
        # Durable committed reference (issue #180 review R1, rounds 2-4): the
        # ledger is append-only and the witness is the UNION of every slug
        # ever present in a committed ledger version — a necessarily-
        # predating reference for any deletion (uncommitted or committed,
        # upstream or not). Every witnessed slug (any status) must survive in
        # the working tree as a ledger row or a rendered census slug.
        # Three cases (review R4, rounds 3-4): an OPERATIONAL failure to read
        # a reference that should exist FAILS CLOSED; a verifiably
        # history-free environment (no .git, or a ledger never committed —
        # contract: the #148 C12 frozen sandbox test) skips the committed-row
        # comparison with a loud stdout WARN; otherwise the witness enforces.
        committed_slugs, committed_error = _committed_ledger_slugs()
        if committed_error is not None:
            print(f"FAIL: the deletion guard cannot read its committed ledger "
                  f"reference ({committed_error}) — deletion integrity cannot "
                  f"be verified; repair the repository reference first")
            return 1
        if committed_slugs is None:
            print("WARN: no committed ledger reference exists in this "
                  "environment (not a git repository, or the ledger was "
                  "never committed) — the committed-row deletion guard is "
                  "INACTIVE here; the working-tree MISSING/DELETED checks "
                  "still govern")
        else:
            gone = sorted(committed_slugs - all_ledger - _doc_slugs(existing))
            for slug in gone:
                print(f"DELETED {slug}", file=sys.stderr)
            if gone:
                print("FAIL: committed ledger rows deleted from the register "
                      "(absent from the working-tree ledger AND the rendered "
                      "inventory) — restore them from git history")
                return 1
        # Real drift anywhere in the census is a gate failure on its own
        # (issue #143 AC2): the docs copy matching the regeneration must not
        # launder a CHANGED sibling into an OK verdict.
        drifted = [row for row in rows if row["gate_changed"]]
        if drifted:
            for row in drifted:
                print(f"CHANGED {row['slug']}: " + "; ".join(row["gate_changed"]))
            print("FAIL: inventory drift — regenerate with python scripts/gen_trace_drift_inventory.py")
            return 1
        # A nonzero verify-checkpoint exit with no CHANGED lines is a broken
        # leg (missing manifest / invalid check id -> exit 2), not a clean
        # census: fail the gate instead of laundering it (reviewer R8). A
        # trace whose only divergence is the excluded self pair keeps its
        # nonzero exit (the excluded pair IS its exit cause) without
        # tripping this branch.
        broken = [
            row for row in rows
            if row["code"] != 0 and not row["gate_changed"] and not row["self_changed"]
        ]
        if broken:
            for row in broken:
                print(f"ERROR {row['slug']}: verify-checkpoint exited "
                      f"{row['code']} with no CHANGED lines — inspect that "
                      "trace's local checkpoint setup")
            print("FAIL: inventory drift — regenerate with python scripts/gen_trace_drift_inventory.py")
            return 1
        s = existing.find(BEGIN)
        e = existing.find(END)
        if s == -1 or e == -1:
            print("FAIL: docs copy has no regenerated-state markers — run --snapshot")
            return 1
        current = existing[s:e + len(END)]
        if current == dynamic.rstrip("\n"):
            print("inventory --check: OK (docs copy matches live state)")
            return 0
        diff = "\n".join(difflib.unified_diff(
            current.splitlines(), dynamic.splitlines(),
            fromfile="docs copy", tofile="live regeneration", lineterm=""))
        print(diff)
        print("FAIL: inventory drift — regenerate with python scripts/gen_trace_drift_inventory.py")
        return 1

    # regenerate in place
    if DOCS.exists():
        existing = DOCS.read_text(encoding="utf-8")
        s_idx = existing.find(BEGIN)
        e_idx = existing.find(END)
        static = _static_of(existing)
        if s_idx == -1 or e_idx == -1 or (not static and any(
                row["gate_changed"] for row in rows)):
            print("FAIL: docs copy is malformed (missing regenerated-state markers or "
                  "Discovery snapshot); refusing to write — fix it with --snapshot "
                  "--force or restore from git history", file=sys.stderr)
            return 1
        head = existing[:s_idx].rstrip("\n")
        body = head + "\n\n" + dynamic.rstrip("\n") + "\n"
        if static:
            body += "\n" + static
        # Ledger pre-flight + ordering (issue #148, plan F7): the ledger
        # must AHEAD of the inventory in every partial-failure state. --check
        # catches ledger-active slugs missing from the document (MISSING),
        # but never rendered slugs missing from the ledger — so writing the
        # inventory first would let a failed/interrupted ledger write leave a
        # rendered trace unregistered, laundering its later deletion. The
        # pre-flight fails closed before any write (a hung git lookup), the
        # ledger append lands first, and the inventory write is last: a
        # failure in between leaves the ledger ahead, which --check reports
        # as MISSING (the append is idempotent — the slug is already known
        # on the next regeneration, so no duplicate row).
        rendered = [row["slug"] for row in rows]
        ledger = _ledger_file()
        if ledger.exists():
            ledger_text = ledger.read_text(encoding="utf-8")
        elif _ledger_tracked():
            # Tracked but missing: a deletion, not a fresh sandbox. Refuse to
            # rebuild it from the skeleton — that would drop every previously
            # active slug whose trace was also deleted and let the laundering
            # succeed (closeout critic finding FB-001b). Restore from history.
            print(f"FAIL: {ledger.relative_to(REPO)} is tracked but missing — "
                  f"restore it from git history (a deleted ledger is "
                  f"deletion laundering)", file=sys.stderr)
            return 1
        else:
            ledger_text = _LEDGER_SKELETON
        if LEDGER_BEGIN not in ledger_text or LEDGER_END not in ledger_text:
            print(f"FAIL: {ledger.relative_to(REPO)} is malformed (no "
                  f"ledger-rows markers) — restore it from git history",
                  file=sys.stderr)
            return 1
        known = {r[0] for r in _ledger_rows(ledger_text)}
        fresh = [slug for slug in rendered if slug not in known]
        if fresh:
            try:
                rev = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO,
                                     capture_output=True, text=True,
                                     encoding="utf-8", timeout=30)
            except subprocess.TimeoutExpired:
                # Fail closed: a hung git lookup must not leave the rendered
                # inventory and the ledger inconsistent — the ledger is the
                # audit trail, and an unresolvable identity recorded there
                # (or a rendered trace missing from it) is silent drift.
                print("FAIL: git rev-parse HEAD timed out after 30s — "
                      "the local git state is broken; restore it before "
                      "regenerating")
                return 1
            commit = (rev.stdout.strip()
                      if rev.returncode == 0 and rev.stdout.strip()
                      else "-")
            addition = "".join(f"- {slug} | active | {commit} | -\n"
                               for slug in fresh)
            idx = ledger_text.index(LEDGER_END)
            ledger.write_text(ledger_text[:idx] + addition + ledger_text[idx:],
                              encoding="utf-8", newline="\n")
        DOCS.write_text(body, encoding="utf-8", newline="\n")
        print(f"regenerated {DOCS.relative_to(REPO)}")
    else:
        print(f"FAIL: {DOCS.relative_to(REPO)} missing — run --snapshot first")
        return 1
    # Guard/MISSING disclosure (issue #148, plan F7): stderr and exit-code
    # only — the rendered document is never touched by any of it, so
    # consecutive regenerations stay byte-stable (the ledger is committed
    # state, not regenerated content: appends touch only the ledger file,
    # MISSING rows are never rendered into the document).
    status = 0
    for row in rows:
        if row.get("guard_warn"):
            print(f"GUARD WARN {row['slug']}: {row['guard_warn']}", file=sys.stderr)
        if row.get("guard_fail"):
            print(f"GUARD FAIL {row['slug']}: {row['guard_fail']}", file=sys.stderr)
            status = 1
    active = {r[0] for r in _ledger_rows(ledger_text) if r[1] == "active"}
    missing = sorted(active - set(rendered))
    for slug in missing:
        print(f"MISSING {slug}", file=sys.stderr)
    if missing:
        print("FAIL: ledger-active traces missing from the rendered inventory — "
              "restore the trace store or retire the ledger row in "
              "docs/issue-trace-ledger.md", file=sys.stderr)
        status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
