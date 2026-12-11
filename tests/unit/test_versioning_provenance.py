"""Consumer-side versioning provenance probe (issue #67; trace
67-118-release-vendor-provenance, arm's-length acceptance-check authoring).

Pins that a consumer can tell which build they are running: the source-tree
project version must agree with ``hyperv_mcp.__version__`` and ``server.VERSION``;
README must carry the current release's changelog section and today-marker; and
the REAL ``hyperv_server_info`` payload builder must report that version plus
the full provenance field set. Installed metadata can refer to a different
package copy while this worktree is being tested.

Import-level + filesystem only; the single PowerShell provenance probe is
stubbed with the pattern reused from
tests/unit/test_a01_ps_environment.py. No network, no VMs, no secrets.
"""

import json
import os
import re
from pathlib import Path

import hyperv_mcp
import hyperv_mcp.server as server_module
from hyperv_mcp import pswindows
from hyperv_mcp.config import Config

REPO_ROOT = Path(__file__).resolve().parents[2]
README_PATH = REPO_ROOT / "README.md"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
POLICY_PATH = REPO_ROOT / "docs" / "versioning-policy.md"
README_REQUIRED_LITERALS = (
    "this release sets 7",
    "v6→v7 additive",
    "prior-desired persistence",
    "full `.pre-v7 .bak` copy",
    "restore_pre_v7_backup",
    "A 0.26\nconfig with a `network_fault` block also fails on 0.25",
    "self-attested, elevated, version-pinned managed guest agent",
    "SYSTEM scheduled task in the guest to enforce expiry",
    "Only an IN-FLIGHT fault call holding its path lease blocks lifecycle work; an applied profile alone does not.",
    "WinDivert's `windivert:guest:<guest_id>` key carries its VM identity as the guest segment",
    "a guest fault apply is refused while a lifecycle lease is held on the VM the guest_id names",
    "carry no VM identity and still do not trigger lifecycle exclusion",
    "Enable both `destructive.network_fault` and `destructive.elevated_exec`",
    "`%ProgramData%\\HyperV-Mcp\\netfault_agent.ps1` must be the agent shipped",
    "version 2.2.0",
    "`HYPERV_MCP_NETFAULT_AGENT_SHA256` must be readable by the elevated session",
    "`HYPERV_MCP_NETFAULT_MANIFEST_SHA256` must also be readable",
    "manifest-pin availability is required at apply, not expiry",
    "ACL the directory to SYSTEM and Administrators",
    "No installer or deployment script ships.",
)

# The versioning policy must enumerate every bump site and the supporting
# rituals/semantics (issue #67, AC4). Every literal below is required —
# a policy that silently omits a bump site or semantic fails here.
POLICY_REQUIRED_LITERALS = (
    "pyproject.toml",      # bump site: [project] version
    "__version__",         # bump site: src/hyperv_mcp/__init__.py literal
    "test_c03_sdk_port",   # bump site: frozen AC7 re-pin via the issue-16 AMEND
    "README",              # bump site: "## <version> changes" + today-marker
    "AMEND",               # frozen-file amendment procedure
    "hyperv_server_info",  # consumer-side provenance surface
    "git_revision",        # provenance field ...
    "call-time",           # ... whose call-time (not build-identity) semantics
    "tags",                # release tagging convention
    # Historical disambiguation rule (issue #67's founding scenario): the two
    # 0.4.0 builds (proxy-by-default vs the mcp-2.x port) are told apart by
    # hyperv_server_info's mcp_sdk_version field — the policy must name both.
    "0.4.0",
    "mcp_sdk_version",
    "installed distribution metadata",
    "stale in a worktree",
)


# plan-critic round 2: the re-pin reference must be a REAL heading line
# (fragment-linkable), not a substring anywhere; and the README may carry
# today-markers for ONLY the current version — a stale '(<old> today)' from
# a missed previous bump must fail even though it is not the current one.
VENDORED_REPIN_HEADING_RE = re.compile(r"(?m)^#{1,6}[ \t]+vendored-repin[ \t]*$")
TODAY_MARKER_RE = re.compile(r"\((\d+\.\d+\.\d+) today\)")


def _source_project_version() -> str:
    """Read the source-tree [project] version from pyproject.toml."""
    return _pyproject_version()


def _pyproject_version() -> str:
    """The ``[project] version`` literal from pyproject.toml (tomllib on
    3.11+, the targeted literal fallback on the 3.10 floor) — the same
    pattern as tests/unit/test_version_consistency.py."""
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - py3.10 floor
        import re

        text = PYPROJECT_PATH.read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
        assert match, 'pyproject.toml carries no `version = "..."` literal'
        return match.group(1)
    with open(PYPROJECT_PATH, "rb") as fh:
        return tomllib.load(fh)["project"]["version"]


def _fake_provenance_run_ps(monkeypatch):
    """Stub the PowerShell provenance probe (pattern reused from
    test_a01_ps_environment.py) so the payload builder spawns nothing and
    stays deterministic: a multi-marker/ConvertTo-Json probe script gets a
    compact JSON object with all four answers."""
    answers = {
        "path": r"C:\Windows\System32\WindowsPowerShell\v1.0",
        "edition": "Desktop",
        "version": "5.1.19041.4990",
        "psmodulepath": os.environ.get("PSModulePath", ""),
    }
    combined = json.dumps(answers)

    def fake_run_ps(script, *args, **kwargs):
        low = script.lower()
        markers = [m for m in ("psedition", "psversion", "psmodulepath", "pshome") if m in low]
        if len(markers) >= 2 or "convertto-json" in low:
            return pswindows.PSResult(stdout=combined, returncode=0)
        return pswindows.PSResult(stdout=combined, returncode=0)

    monkeypatch.setattr(pswindows, "run_ps", fake_run_ps)


def test_version_literals_single_sourced():
    """AC4: every independent version literal must equal the source-tree
    project version, so no surface can drift on a future bump."""
    ver = _source_project_version()
    assert hyperv_mcp.__version__ == ver, (
        f"src/hyperv_mcp/__init__.py __version__={hyperv_mcp.__version__!r} "
        f"!= pyproject.toml project.version {ver!r}"
    )
    assert server_module.VERSION == ver, (
        f"server.VERSION={server_module.VERSION!r} != pyproject.toml "
        f"project.version {ver!r}"
    )
    assert _pyproject_version() == ver, (
        f"pyproject.toml project.version={_pyproject_version()!r} != "
        f"source-tree project.version {ver!r}"
    )


def test_readme_carries_current_release_section():
    """AC4: README must carry the CURRENT version's changelog section
    (``## <ver> changes``), today-marker (``(<ver> today)``), and policy link, so a
    release that misses the README is caught without reading source."""
    ver = _source_project_version()
    text = README_PATH.read_text(encoding="utf-8")
    assert f"## {ver} changes" in text, (
        f"README.md has no '## {ver} changes' section; every release must "
        "add its changelog section (PR #121 convention)"
    )
    assert text.count(f"({ver} today)") == 1, (
        f"README.md must carry EXACTLY ONE '({ver} today)' marker (found "
        f"{text.count(f'({ver} today)')}); a stale duplicate would let two "
        "releases both claim to be 'today'"
    )
    # plan-critic round 2: stale PREVIOUS-release markers are the real
    # regression shape (a missed marker edit on the last bump) — enumerate
    # every semantic-version today-marker and require the whole set to be
    # exactly the current version.
    markers = sorted(set(TODAY_MARKER_RE.findall(text)))
    assert markers == [ver], (
        f"README today-markers {markers} must be exactly [{ver!r}]; any "
        "stale '(<old> today)' means a bump missed the marker rotation"
    )
    # The release-policy document is unchanged by this capability release.
    section = text.split(f"## {ver} changes", 1)[1].split("\n## ", 1)[0]
    assert len([ln for ln in section.splitlines() if ln.strip()]) >= 3, (
        f"the README '## {ver} changes' section must carry real release "
        "notes (>= 3 non-empty lines), not an empty heading"
    )


def test_readme_network_fault_operational_requirements():
    text = README_PATH.read_text(encoding="utf-8")
    missing = [literal for literal in README_REQUIRED_LITERALS if literal not in text]
    assert missing == [], f"README network-fault guidance is missing: {missing}"


def test_readme_preserves_release_history():
    """Guard against over-assertion: the README's historical 0.12.0 section
    stays present after future bumps (history is append-only)."""
    text = README_PATH.read_text(encoding="utf-8")
    assert "## 0.12.0 changes" in text, (
        "README.md lost its historical '## 0.12.0 changes' section; release "
        "history sections must be preserved, not rewritten"
    )


def test_server_info_payload_reports_full_provenance(monkeypatch):
    """AC4: the real hyperv_server_info payload builder (default Config,
    a01-style provenance stub) reports the source-tree version and the full
    provenance field set — the consumer-side build-distinguishability
    surface. git_revision is a call-time tree probe, so only its presence
    and shape are pinned, never its value."""
    _fake_provenance_run_ps(monkeypatch)
    cfg = Config()
    payload = server_module._server_info_payload(cfg)

    required = (
        "version",
        "git_revision",
        "powershell",
        "hyperv_target",
        "config_path",
        "config_sha256",
        "mcp_sdk_version",
        "protocol_version",
        "feature_flags",
    )
    missing = [field for field in required if field not in payload]
    assert missing == [], (
        f"_server_info_payload is missing provenance fields: {missing}"
    )
    project_version = _source_project_version()
    assert payload["version"] == project_version, (
        f"_server_info_payload version {payload['version']!r} != source-tree "
        f"project.version {project_version!r}"
    )
    assert isinstance(payload["git_revision"], str) and payload["git_revision"], (
        "_server_info_payload git_revision is empty; it must carry the "
        "call-time tree revision or the literal 'unknown' for installed "
        "builds — never blank"
    )


def test_versioning_policy_document_names_every_required_topic():
    """The existing versioning-policy companion remains available."""
    assert POLICY_PATH.is_file()
    assert "[docs/versioning-policy.md](docs/versioning-policy.md)" in README_PATH.read_text(encoding="utf-8"), (
        "README.md must link to docs/versioning-policy.md"
    )
    text = POLICY_PATH.read_text(encoding="utf-8")
    missing = [literal for literal in POLICY_REQUIRED_LITERALS if literal not in text]
    assert missing == [], f"versioning policy is missing existing topics: {missing}"
    assert VENDORED_REPIN_HEADING_RE.search(text), "vendored-repin heading must remain fragment-linkable"
