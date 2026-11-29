#!/usr/bin/env bash
# Issue #169 frozen acceptance-check leg driver.
#
# Structure follows the check-c.sh frozen-driver pattern (the 95-69-37-57-56-110
# trace). run_one() cds into the tree under test before invoking this script:
# the disposable base worktree for the base leg, the real repository root for
# the head leg. The tree under test comes from the cwd (never BASH_SOURCE); the
# interpreter comes from the MAIN checkout's venv discovered through git's
# common dir. PYTHONPATH pins the tree under test ahead of any editable install
# (the vacuous-base trap: the venv also carries a NON-EDITABLE hyperv_mcp in
# site-packages, so a bare `python` imports the wrong tree).
#
# The driver REFUSES (exit 125) when hyperv_mcp resolves from outside the tree
# under test, so a leg can never silently grade another tree.
#
# Usage: bash tests/unit/_i169_leg.sh <pytest args...>
# HYPERV_MCP_PYTHON overrides the interpreter.

set -uo pipefail

[ "$#" -ge 1 ] || { echo "usage: _i169_leg.sh <pytest-node-id> [more...]" >&2; exit 2; }
tree="$(pwd -P)"

resolve_main_root() {
  local common base
  common="$(git rev-parse --git-common-dir 2>/dev/null || true)"
  if [ -n "$common" ]; then
    case "$common" in
      /* | [A-Za-z]:/* | [A-Za-z]:*)
        ;;
      *)
        common="$tree/$common"
        ;;
    esac
    if base="$(cd "$common/.." 2>/dev/null && pwd -P)"; then
      printf '%s\n' "$base"
      return 0
    fi
  fi
  return 1
}

py="${HYPERV_MCP_PYTHON:-}"
if [ -z "$py" ]; then
  if main_root="$(resolve_main_root)" && [ -x "$main_root/.venv/Scripts/python.exe" ]; then
    py="$main_root/.venv/Scripts/python.exe"
  elif [ -x "$tree/.venv/Scripts/python.exe" ]; then
    py="$tree/.venv/Scripts/python.exe"
  else
    echo "_i169_leg: no interpreter found (set HYPERV_MCP_PYTHON)" >&2
    exit 127
  fi
fi
if [ ! -x "$py" ] || [ ! -d "$tree/src/hyperv_mcp" ] || [ ! -f "$tree/pyproject.toml" ]; then
  echo "_i169_leg: interpreter or repository root not found: py=$py tree=$tree" >&2
  exit 126
fi

export PYTHONPATH="$tree/src${PYTHONPATH:+:$PYTHONPATH}"

# Prove in the log which tree this leg imported, and refuse any other.
"$py" - "$tree" <<'PYEOF'
import pathlib
import sys

root = pathlib.Path(sys.argv[1]).resolve()
import hyperv_mcp  # noqa: E402

imported = pathlib.Path(hyperv_mcp.__file__).resolve()
print(f"_i169_leg: python={sys.version.split()[0]} hyperv_mcp={imported}")
try:
    rel = imported.relative_to(root)
except ValueError:
    rel = None
if rel is None or rel.parts[:2] != ("src", "hyperv_mcp"):
    print(
        f"_i169_leg: REFUSING - hyperv_mcp imported from outside this leg's src: {imported}",
        file=sys.stderr,
    )
    sys.exit(125)
PYEOF
[ "$?" -eq 0 ] || exit 125

exec "$py" -m pytest "$@"
