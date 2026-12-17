"""Self-reference safety of the drift-inventory generator (issue #143).

The 63-66-119-collated trace's C8 pair pins docs/issue-trace-drift-inventory.md
itself, so every regeneration used to change the hash the gate compares
against — the quine behind the regenerate -> re-AMEND -> regenerate ritual and
the --no-verify pre-push bypass. These pins hold the fix's contract:

- the census classifies self-pinned pairs out of the gate verdict (AC1),
- a real sibling drift still fails `--check` and names the trace even when
  the docs copy matches the regeneration (AC2),
- the self pair's verdict stays visible in the generated document (AC3),
- the informational verdict reads the WORKING-TREE blob id
  (`git hash-object`, applying the repo's LF filter), which moves with
  neither the regeneration nor the commit of the document.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "gen_trace_drift_inventory.py"
_SPEC = importlib.util.spec_from_file_location("gen_trace_drift_inventory", _SCRIPT)
mod = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(mod)
# Register under the module name so a runner provenance plugin can record the
# extracted generator's import origin (inside_tree) at session end.
sys.modules.setdefault("gen_trace_drift_inventory", mod)


def _write_manifest(path: Path, rows: list[tuple[str, str, str, str]]) -> None:
    lines = [f"# issue-tracer checkpoint manifest v1 rows={len(rows)}"]
    for i, (kind, target, blob, check) in enumerate(rows, 1):
        lines.append(
            f"{i}\t{kind}\t{target}\t{blob}\t100644\t{check}\tbash check-{check}.sh\t-\t{'0' * 32}\t-"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repo fixture: one trace manifest pinning the inventory path (the
    self pair) plus one sibling manifest pinning an unrelated file."""
    traces = tmp_path / ".agents" / "issue-traces"
    self_slug = "63-66-119-collated"
    sibling = "sibling-wave"
    for slug in (self_slug, sibling):
        (traces / slug / "repro").mkdir(parents=True)
    _write_manifest(
        traces / self_slug / "repro" / "checkpoint.manifest",
        [("CHECKPOINT", mod.SELF_PATH, "f" * 40, "C8")],
    )
    _write_manifest(
        traces / sibling / "repro" / "checkpoint.manifest",
        [("CHECKPOINT", "README.md", "3" * 40, "C1")],
    )
    monkeypatch.setattr(mod, "REPO", tmp_path)
    monkeypatch.setattr(mod, "TRACES", traces)
    monkeypatch.setattr(mod, "DOCS", tmp_path / "docs" / "issue-trace-drift-inventory.md")
    return tmp_path


def _fake_verify(monkeypatch: pytest.MonkeyPatch, outputs: dict[str, str]) -> None:
    def _verify(slug: str):
        out = outputs.get(slug, "")
        code = 1 if "CHANGED " in out else 0
        return code, out

    monkeypatch.setattr(mod, "_verify", _verify)


OK_SELF = "OK " + mod.SELF_PATH + "\n"
CHANGED_SELF = f"CHANGED {mod.SELF_PATH} {'f' * 40} {'a' * 40} (C8)\n"
OK_SIBLING = "OK README.md\n"
CHANGED_SIBLING = f"CHANGED README.md {'3' * 40} {'9' * 40} (C1)\n"


def _seed_docs(root: Path) -> Path:
    docs = root / "docs" / "issue-trace-drift-inventory.md"
    docs.parent.mkdir()
    docs.write_text(
        "# Issue-trace checkpoint inventory\n\nstale body\n",
        encoding="utf-8", newline="\n",
    )
    return docs


def _main(monkeypatch: pytest.MonkeyPatch, *flags: str) -> int:
    monkeypatch.setattr(sys, "argv", ["gen_trace_drift_inventory.py", *flags])
    return mod.main()


def test_self_pair_moves_and_check_is_stable(tmp_path, monkeypatch, capsys):
    """AC1: the self-pinned pair moved (working tree differs from the frozen
    blob), the operator regenerates, then runs --check twice — both exit 0
    with no manifest re-AMEND between."""
    root = _sandbox(tmp_path, monkeypatch)
    _fake_verify(monkeypatch, {
        "63-66-119-collated": CHANGED_SELF,
        "sibling-wave": "OK README.md\n",
    })
    _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0  # seed the markers
    assert _main(monkeypatch) == 0  # regenerate in place
    first = _main(monkeypatch, "--check")
    second = _main(monkeypatch, "--check")
    assert first == 0, capsys.readouterr().out
    assert second == 0, capsys.readouterr().out
    # and the flow never edited the manifest:
    manifest = root / ".agents/issue-traces/63-66-119-collated/repro/checkpoint.manifest"
    assert "AMEND" not in manifest.read_text(encoding="utf-8")


def test_sibling_drift_still_fails_the_gate(tmp_path, monkeypatch, capsys):
    """AC2: a genuinely drifted sibling fails --check and names the trace —
    even when the docs copy already matches the regeneration."""
    root = _sandbox(tmp_path, monkeypatch)
    _fake_verify(monkeypatch, {
        "63-66-119-collated": OK_SELF,
        "sibling-wave": CHANGED_SIBLING,
    })
    _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0  # seed the markers + record the drift
    assert _main(monkeypatch) == 0  # regenerate: the docs copy now MATCHES live
    body = (root / "docs" / "issue-trace-drift-inventory.md").read_text(encoding="utf-8")
    assert "sibling-wave" in body  # the drift is recorded in the census
    rc = _main(monkeypatch, "--check")
    assert rc == 1
    captured = capsys.readouterr().out + capsys.readouterr().err
    assert "sibling-wave" in captured  # ...and --check still names it


def test_self_pair_verdict_is_visible_in_generated_doc(tmp_path, monkeypatch, capsys):
    """AC3: the self pair stays in the document with its committed-vs-frozen
    verdict in a labelled section."""
    root = _sandbox(tmp_path, monkeypatch)
    _fake_verify(monkeypatch, {
        "63-66-119-collated": CHANGED_SELF,
        "sibling-wave": "OK README.md\n",
    })
    docs = _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0  # seed the markers
    assert _main(monkeypatch) == 0
    body = docs.read_text(encoding="utf-8")
    assert "Self-referential pairs" in body
    assert "63-66-119-collated" in body
    assert "63-66-119-collated` C8 (informational" in body  # AC3: the pair stays visible, no doc-derived value rendered
    assert "matches the frozen pin" not in body  # no dead rendered comparison (critic finding 4)
    assert "diverged from the frozen pin" not in body


def test_rendered_mechanism_text_names_the_working_tree_blob(tmp_path, monkeypatch):
    """R5 pin: the generated section describes the mechanism the code
    actually uses (`git hash-object` on the working tree), not a stale
    description of a rejected design (`git ls-tree HEAD`)."""
    root = _sandbox(tmp_path, monkeypatch)
    _fake_verify(monkeypatch, {
        "63-66-119-collated": CHANGED_SELF,
        "sibling-wave": "OK README.md\n",
    })
    docs = _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0
    assert _main(monkeypatch) == 0
    body = docs.read_text(encoding="utf-8")
    # R5 pin, second round: NO document-derived value is rendered at all
    # (critic finding 4, twice over) — and the rejected designs are named
    # only in the generator's own docstring, never the doc.
    assert "git hash-object" not in body
    assert "git ls-tree HEAD" not in body
    assert "live doc blob" not in body


def test_broken_leg_fails_the_gate(tmp_path, monkeypatch, capsys):
    """R8 pin: a nonzero verify-checkpoint exit with no CHANGED lines
    (missing manifest -> exit 2) fails --check instead of rendering
    clean; a trace whose only divergence is the excluded self pair does
    NOT trip the broken-leg branch."""
    root = _sandbox(tmp_path, monkeypatch)
    _fake_verify(monkeypatch, {
        "63-66-119-collated": CHANGED_SELF,
        "sibling-wave": "",  # exit 0: clean sibling
    })

    def _verify_with_broken(slug: str):
        if slug == "63-66-119-collated":
            return 1, CHANGED_SELF  # self-pair divergence only: NOT broken
        return 2, "FAIL: no such manifest"  # broken leg, no CHANGED lines

    monkeypatch.setattr(mod, "_verify", _verify_with_broken)
    docs = _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0
    # Seed a ledger first: the _sandbox is not a git repo, so regenerate
    # bootstraps it from the skeleton. The ledger check now runs before the
    # broken-leg check (closeout critic FB-001a), so --check needs a valid
    # ledger to reach the broken-leg branch.
    assert _main(monkeypatch) == 0
    body = docs.read_text(encoding="utf-8")
    # R8 render pin: the broken leg renders as its exit code, never "clean"
    assert "| sibling-wave | 0 | 0 | 0 | exit 2 |" in body
    rc = _main(monkeypatch, "--check")
    assert rc == 1
    captured = capsys.readouterr().out + capsys.readouterr().err
    assert "sibling-wave" in captured


def test_self_pair_extraction_prefers_the_last_row(tmp_path):
    """The manifest's effective blob per check-id is the LAST row (the
    AMEND-path rule), not the first."""
    manifest = tmp_path / "checkpoint.manifest"
    _write_manifest(
        manifest,
        [("CHECKPOINT", mod.SELF_PATH, "a" * 40, "C8"),
         ("AMEND", mod.SELF_PATH, "b" * 40, "C8"),
         ("CHECKPOINT", "README.md", "c" * 40, "C1")],
    )
    pairs = mod._manifest_self_pairs(manifest)
    assert pairs == [{"check": "C8", "blob": "b" * 40}]


def test_table_cell_is_identical_whatever_the_self_pair_reads(tmp_path, monkeypatch):
    """Final-critic round-2 finding: the summary table's verify-checkpoint
    cell must not depend on the excluded self pair's own OK/CHANGED state —
    otherwise a re-anchored document flip-flops between two renderings and
    --check never passes. Render the same census once with the self pair
    OK and once CHANGED: the two documents must be byte-identical."""
    body_by_state = {}
    for self_state in ("OK", "CHANGED"):
        root = _sandbox(tmp_path / self_state, monkeypatch)
        out = OK_SELF if self_state == "OK" else CHANGED_SELF
        _fake_verify(monkeypatch, {
            "63-66-119-collated": out,
            "sibling-wave": OK_SIBLING,
        })
        docs = _seed_docs(root)
        assert _main(monkeypatch, "--snapshot") == 0
        assert _main(monkeypatch) == 0  # regenerate in place
        body_by_state[self_state] = docs.read_text(encoding="utf-8")
    ok_body = body_by_state["OK"]
    changed_body = body_by_state["CHANGED"]
    # strip the parts that legitimately differ (the self line inside
    # verify output never enters the doc; the docs should be identical)
    assert ok_body == changed_body, (
        "the rendered document depends on the excluded self pair's state"
    )
    assert "| 63-66-119-collated |" in ok_body
    assert "exit 1" not in ok_body.split("## Self-referential")[0].split("| 63-66-119-collated |")[1]


def test_missing_trace_is_disclosed_and_check_fails(tmp_path):
    """AC12 (issue #148, plan F7): a deleted trace can no longer be laundered
    out of the census — after deletion both the store and the document lack
    the slug, so only the committed ledger (docs/issue-trace-ledger.md) can
    see it. Three arms in one sandbox:

    1. delete — regeneration discloses `MISSING <slug>` on stderr and exits
       nonzero; consecutive regenerations are byte-stable (document AND
       ledger); --check fails naming the slug.
    2. retire — flipping the ledger row to retired silences the MISSING and
       --check goes clean, with byte-stable regenerations on either side.
    3. store-present/document-absent — removing the rendered row by hand
       fails --check via the same MISSING detection; regenerating restores
       the document and --check passes.

    Subprocess harness: the REAL generator, the REAL amend guard
    (scripts/verify_amend_verbatim.py) and the vendored repro-check.sh are
    copied into a throwaway git repo, so the census runs the real
    verify-checkpoint legs rather than fakes. The guard itself never fires
    in the sandbox: docs/amend-guard-baseline.json is absent there — the
    guard's activation switch by design — so this test exercises the
    ledger arm in isolation.
    """
    import hashlib
    import shutil
    import subprocess

    repo_src = _SCRIPT.parents[1]
    sandbox = tmp_path / "sandbox"
    gen = sandbox / "scripts" / "gen_trace_drift_inventory.py"
    guard = sandbox / "scripts" / "verify_amend_verbatim.py"
    vendored = (repo_src / ".agents" / "skills" / "issue-tracer" /
                "scripts" / "repro-check.sh")
    for d in (
        sandbox / "scripts",
        sandbox / "docs",
        sandbox / ".agents" / "skills" / "issue-tracer" / "scripts",
        sandbox / ".agents" / "issue-traces" / "alpha-sandbox-trace" / "repro",
        sandbox / ".agents" / "issue-traces" / "beta-sandbox-trace" / "repro",
    ):
        d.mkdir(parents=True)
    shutil.copyfile(_SCRIPT, gen)
    shutil.copyfile(repo_src / "scripts" / "verify_amend_verbatim.py", guard)
    shutil.copyfile(vendored,
                    sandbox / ".agents" / "skills" / "issue-tracer" /
                    "scripts" / "repro-check.sh")
    # the vendored verifier sources a sibling helper; without it the verifier dies
    # before reading any manifest (the CI fallback path has no user-level copy)
    shutil.copyfile(vendored.with_name("github-api.sh"),
                    sandbox / ".agents" / "skills" / "issue-tracer" /
                    "scripts" / "github-api.sh")
    readme = sandbox / "README.md"
    readme.write_text("# sandbox readme\n", encoding="utf-8", newline="\n")
    data = readme.read_bytes()
    blob = hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()
    traces = sandbox / ".agents" / "issue-traces"
    for slug in ("alpha-sandbox-trace", "beta-sandbox-trace"):
        _write_manifest(traces / slug / "repro" / "checkpoint.manifest",
                        [("CHECKPOINT", "README.md", blob, "C1")])

    def _git(*args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.email=trace@example.invalid",
             "-c", "user.name=trace sandbox", *args],
            cwd=sandbox, capture_output=True, text=True, check=True)

    _git("init", "-q")
    _git("add", "-A")
    _git("commit", "-q", "-m", "sandbox seed")

    def _gen(*flags: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(gen), *flags],
            cwd=sandbox, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=180)

    def _doc() -> bytes:
        return (sandbox / "docs" / "issue-trace-drift-inventory.md").read_bytes()

    def _ledger() -> bytes:
        return (sandbox / "docs" / "issue-trace-ledger.md").read_bytes()

    assert _gen("--snapshot").returncode == 0  # seed the markers
    seeded = _gen()  # first regen: appends BOTH slugs to the ledger
    assert seeded.returncode == 0, seeded.stderr
    ledger1 = _ledger().decode("utf-8")
    assert "- alpha-sandbox-trace | active |" in ledger1
    assert "- beta-sandbox-trace | active |" in ledger1

    # Arm 1: delete a trace — the ledger discloses what the census can no
    # longer see, both regenerations stay byte-stable, --check fails.
    shutil.rmtree(traces / "alpha-sandbox-trace")
    deleted = _gen()
    assert deleted.returncode == 1
    assert "MISSING alpha-sandbox-trace" in deleted.stderr
    doc2, ledger2 = _doc(), _ledger()
    again = _gen()
    assert again.returncode == 1
    assert "MISSING alpha-sandbox-trace" in again.stderr
    assert _doc() == doc2  # byte-stable: MISSING is never rendered
    assert _ledger() == ledger2  # the ledger is committed state, not regen content
    checked = _gen("--check")
    assert checked.returncode == 1
    assert "MISSING alpha-sandbox-trace" in checked.stderr

    # Arm 2: retire the deleted slug — the only manual ledger edit — and
    # the census goes clean with byte-stable regenerations.
    retired = ledger2.decode("utf-8").replace(
        "- alpha-sandbox-trace | active |",
        "- alpha-sandbox-trace | retired |", 1)
    (sandbox / "docs" / "issue-trace-ledger.md").write_text(
        retired, encoding="utf-8", newline="\n")
    clean = _gen()
    assert clean.returncode == 0, clean.stderr
    assert "MISSING" not in clean.stderr
    assert _doc() == doc2  # retirement changed no rendered byte
    assert _gen().returncode == 0  # second regen: still byte-stable, still clean
    assert _doc() == doc2
    assert _gen("--check").returncode == 0

    # Arm 3: store present, document row removed by hand — --check fails
    # via the MISSING detection; regenerating restores the document.
    doc_path = sandbox / "docs" / "issue-trace-drift-inventory.md"
    surgically_reduced = "\n".join(
        line for line in doc_path.read_text(encoding="utf-8").splitlines()
        if not line.startswith("| beta-sandbox-trace |")) + "\n"
    doc_path.write_text(surgically_reduced, encoding="utf-8", newline="\n")
    tampered = _gen("--check")
    assert tampered.returncode == 1
    assert "MISSING beta-sandbox-trace" in tampered.stderr
    restored = _gen()
    assert restored.returncode == 0, restored.stderr
    assert _doc() == doc2  # the regeneration rebuilt the exact census bytes
    assert _gen("--check").returncode == 0


def test_census_slug_missing_from_ledger_is_reported_as_deleted(
        tmp_path, monkeypatch, capsys):
    root = _sandbox(tmp_path, monkeypatch)
    _fake_verify(monkeypatch, {
        "63-66-119-collated": OK_SELF,
        "sibling-wave": OK_SIBLING,
    })
    docs = _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0
    assert _main(monkeypatch) == 0
    doc_text = docs.read_text(encoding="utf-8")
    doc_text = doc_text.replace(
        mod.END,
        "| deleted-census-slug | 0 | 0 | 0 | clean |\n" + mod.END,
    )
    docs.write_text(doc_text, encoding="utf-8", newline="\n")
    monkeypatch.setattr(
        mod, "_committed_ledger_slugs", lambda: ({"deleted-census-slug"}, None))

    rc = _main(monkeypatch, "--check")

    assert rc != 0
    assert "DELETED deleted-census-slug" in capsys.readouterr().err


def test_census_with_no_deleted_slug_passes(tmp_path, monkeypatch, capsys):
    root = _sandbox(tmp_path, monkeypatch)
    _fake_verify(monkeypatch, {
        "63-66-119-collated": OK_SELF,
        "sibling-wave": OK_SIBLING,
    })
    _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0
    assert _main(monkeypatch) == 0
    monkeypatch.setattr(mod, "_committed_ledger_slugs", lambda: (set(), None))

    rc = _main(monkeypatch, "--check")

    captured = capsys.readouterr()
    assert rc == 0, captured.out + captured.err
    assert "DELETED" not in captured.err


def test_census_committed_witness_slug_absent_from_live_sources_is_deleted(
        tmp_path, monkeypatch, capsys):
    """The committed-row DELETED arm (gone = committed_slugs - all_ledger -
    _doc_slugs): a slug witnessed in a committed ledger version but absent from
    BOTH the working-tree ledger AND the rendered inventory. The working-tree
    DELETED arm must not mask it — the slug is in neither live source — so this
    reaches the committed witness and fails closed."""
    root = _sandbox(tmp_path, monkeypatch)
    _fake_verify(monkeypatch, {
        "63-66-119-collated": OK_SELF,
        "sibling-wave": OK_SIBLING,
    })
    _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0
    assert _main(monkeypatch) == 0
    # A committed witness slug present in NO live source (not in the ledger,
    # not in the rendered census), so the earlier working-tree arm cannot fire.
    monkeypatch.setattr(
        mod, "_committed_ledger_slugs", lambda: ({"committed-only-slug"}, None))

    rc = _main(monkeypatch, "--check")

    captured = capsys.readouterr()
    assert rc != 0, captured.out + captured.err
    assert "DELETED committed-only-slug" in captured.err


def test_committed_ledger_witness_passes_full_history_to_both_walks(
        tmp_path, monkeypatch):
    """SP-001: the committed-deletion witness walks with --full-history on BOTH
    the --all and HEAD log calls, so a TREESAME merge cannot simplify a ledger
    version out of the witness. Removing the flag from either walk fails this
    pin independently."""
    import subprocess as _sp
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    monkeypatch.setattr(mod, "REPO", repo)

    calls: list[list[str]] = []
    ledger_body = (mod.LEDGER_BEGIN + "\n- witness-slug | active | h\n"
                   + mod.LEDGER_END + "\n")

    def fake_run(argv, **kwargs):
        argv = list(argv)
        calls.append(argv)

        class _R:
            returncode = 0
            stdout = ""
            stderr = ""

        r = _R()
        if "--is-shallow-repository" in argv:
            r.stdout = "false\n"
        elif "log" in argv:
            r.stdout = "aaaa\n"
        elif "ls-tree" in argv:
            r.stdout = ("100644 blob " + "x" * 40 + "\t"
                        + mod._LEDGER_REF_PATH + "\n")
        elif "show" in argv:
            r.stdout = ledger_body
        return r

    monkeypatch.setattr(_sp, "run", fake_run)

    slugs, err = mod._committed_ledger_slugs()
    assert err is None, err
    assert slugs == {"witness-slug"}
    log_calls = [c for c in calls if "log" in c]
    assert len(log_calls) == 2, log_calls
    for c in log_calls:
        assert "--full-history" in c, c


def test_deleted_ledger_fails_check_closed(tmp_path, monkeypatch, capsys):
    """FB-001 (issue #148 plan F7, reviewer round): a DELETED ledger is not
    an empty one — with an empty one the deletion-laundering guard would
    see no active rows and let every ledger-active trace silently pass as
    rendered. --check must fail closed on a missing ledger (exit 1), with
    the disclosure on stdout (the host pre-push hook discards stderr)."""
    root = _sandbox(tmp_path, monkeypatch)
    _fake_verify(monkeypatch, {
        "63-66-119-collated": OK_SELF,
        "sibling-wave": OK_SIBLING,
    })
    _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0
    assert _main(monkeypatch) == 0  # regenerate: bootstraps the ledger
    ledger = root / "docs" / "issue-trace-ledger.md"
    assert ledger.exists()
    ledger.unlink()
    rc = _main(monkeypatch, "--check")
    assert rc == 1
    captured = capsys.readouterr()
    assert "missing or malformed" in captured.out


def test_marker_less_ledger_fails_check_closed(tmp_path, monkeypatch, capsys):
    """FB-001: a ledger whose ledger-rows markers are stripped is
    malformed (its machine rows are unparseable) — --check fails closed
    (exit 1) with the disclosure on stdout."""
    root = _sandbox(tmp_path, monkeypatch)
    _fake_verify(monkeypatch, {
        "63-66-119-collated": OK_SELF,
        "sibling-wave": OK_SIBLING,
    })
    _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0
    assert _main(monkeypatch) == 0  # regenerate: bootstraps the ledger
    ledger = root / "docs" / "issue-trace-ledger.md"
    ledger.write_text(
        "# Issue-trace ledger\n\nno machine rows section here\n",
        encoding="utf-8", newline="\n",
    )
    rc = _main(monkeypatch, "--check")
    assert rc == 1
    captured = capsys.readouterr()
    assert "missing or malformed" in captured.out


def test_tracked_but_missing_ledger_refuses_regen(tmp_path):
    """FB-001b (closeout critic + re-review): a ledger committed in HEAD but
    missing from the working tree is a DELETION, not a fresh sandbox —
    regenerate must fail closed (exit 1) and must NOT rebuild it from the
    skeleton (which would drop every previously active slug whose trace was
    also deleted, laundering it). The check is HEAD-based (git cat-file -e),
    so BOTH a staged `git rm` (arm A — the deliberate case) and an unstaged
    `rm` (arm B — the careless case) are refused; only a ledger never
    committed (a fresh sandbox / non-git tmp root) bootstraps. The untracked
    bootstrap case is covered by the other self-ref tests (their _sandbox is
    not a git repo)."""
    import hashlib
    import shutil
    import subprocess

    repo_src = _SCRIPT.parents[1]
    sandbox = tmp_path / "sandbox"
    gen = sandbox / "scripts" / "gen_trace_drift_inventory.py"
    guard = sandbox / "scripts" / "verify_amend_verbatim.py"
    vendored = (repo_src / ".agents" / "skills" / "issue-tracer" /
                "scripts" / "repro-check.sh")
    for d in (
        sandbox / "scripts",
        sandbox / "docs",
        sandbox / ".agents" / "skills" / "issue-tracer" / "scripts",
        sandbox / ".agents" / "issue-traces" / "alpha-sandbox-trace" / "repro",
    ):
        d.mkdir(parents=True)
    shutil.copyfile(_SCRIPT, gen)
    shutil.copyfile(repo_src / "scripts" / "verify_amend_verbatim.py", guard)
    shutil.copyfile(vendored,
                    sandbox / ".agents" / "skills" / "issue-tracer" /
                    "scripts" / "repro-check.sh")
    # the vendored verifier sources a sibling helper; without it the verifier dies
    # before reading any manifest (the CI fallback path has no user-level copy)
    shutil.copyfile(vendored.with_name("github-api.sh"),
                    sandbox / ".agents" / "skills" / "issue-tracer" /
                    "scripts" / "github-api.sh")
    readme = sandbox / "README.md"
    readme.write_text("# sandbox readme\n", encoding="utf-8", newline="\n")
    data = readme.read_bytes()
    blob = hashlib.sha1(b"blob %d\x00" % len(data) + data).hexdigest()
    traces = sandbox / ".agents" / "issue-traces"
    _write_manifest(traces / "alpha-sandbox-trace" / "repro" / "checkpoint.manifest",
                    [("CHECKPOINT", "README.md", blob, "C1")])

    def _git(*args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.email=trace@example.invalid",
             "-c", "user.name=trace sandbox", *args],
            cwd=sandbox, capture_output=True, text=True, check=True)

    def _gen(*flags: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(gen), *flags],
            cwd=sandbox, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=180)

    def _ledger() -> Path:
        return sandbox / "docs" / "issue-trace-ledger.md"

    _git("init", "-q")
    _git("add", "-A")
    _git("commit", "-q", "-m", "sandbox seed")

    assert _gen("--snapshot").returncode == 0
    seeded = _gen()  # creates the ledger with alpha-sandbox-trace active
    assert seeded.returncode == 0, seeded.stderr
    assert "- alpha-sandbox-trace | active |" in _ledger().read_text(encoding="utf-8")
    _git("add", "-A")
    _git("commit", "-q", "-m", "seed ledger")  # make the ledger git-committed
    assert _ledger().exists()

    # Arm A: staged deletion (git rm) — the deliberate laundering path.
    _git("rm", "-q", "docs/issue-trace-ledger.md")
    refused = _gen()
    assert refused.returncode == 1, refused.stderr
    assert "tracked but missing" in refused.stderr
    assert not _ledger().exists()  # the skeleton was NOT written
    # Restore the ledger (working tree + index) for arm B.
    _git("checkout", "-q", "HEAD", "--", "docs/issue-trace-ledger.md")
    assert _ledger().exists()

    # Arm B: unstaged deletion (rm) — the careless path.
    _ledger().unlink()
    refused2 = _gen()
    assert refused2.returncode == 1, refused2.stderr
    assert "tracked but missing" in refused2.stderr
    assert not _ledger().exists()


def test_ok_line_containing_the_self_path_is_not_excluded(tmp_path, monkeypatch):
    """FB-009 (PR-144 RISK-02): an OK line whose PATH FIELD merely CONTAINS
    the self path must be counted as a sibling OK, not silently excluded —
    the old substring test (SELF_PATH not in line) excluded it. KILLS:
    reverting gate_ok to the substring form drops the pair from the census
    (pairs/OK render 0/0 instead of 1/1)."""
    root = _sandbox(tmp_path, monkeypatch)
    # Repoint the sibling manifest at a path that CONTAINS the self path
    # (a field-level match keeps it a sibling; only exact equality is the
    # self pair).
    traces = root / ".agents" / "issue-traces"
    _write_manifest(
        traces / "sibling-wave" / "repro" / "checkpoint.manifest",
        [("CHECKPOINT", mod.SELF_PATH + ".bak", "3" * 40, "C1")],
    )
    _fake_verify(monkeypatch, {
        "63-66-119-collated": OK_SELF,
        "sibling-wave": f"OK {mod.SELF_PATH}.bak\n",
    })
    _seed_docs(root)
    assert _main(monkeypatch, "--snapshot") == 0
    assert _main(monkeypatch) == 0  # regenerate in place
    body = (root / "docs" / "issue-trace-drift-inventory.md").read_text(encoding="utf-8")
    assert "| sibling-wave | 1 | 1 | 0 |" in body


def test_verifier_selection_prefers_user_level(tmp_path, monkeypatch):
    """Issue #148 (final-critic round 2): the drift gate's _verifier()
    selection must prefer the user-level v1+v2-capable repro-check.sh and
    fall back to the vendored path. Pins both arms against the real
    generator module."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "gendi", "scripts/gen_trace_drift_inventory.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fake_home = tmp_path / "home"
    monkeypatch.setattr(mod.Path, "home", classmethod(lambda cls: fake_home))
    assert mod._verifier() == mod.REPRO, (
        "without a user-level verifier the vendored path must be the fallback")
    user_scripts = fake_home / ".zcode" / "skills" / "issue-tracer" / "scripts"
    user_scripts.mkdir(parents=True)
    (user_scripts / "repro-check.sh").write_text("#!/bin/sh" + chr(10), encoding="utf-8")
    got = mod._verifier()
    assert Path(got) == user_scripts / "repro-check.sh", (
        f"the user-level verifier must be preferred, got {got}")
