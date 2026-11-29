"""Issue #169 AC2 (amendment wave 2) - what the REAL PowerShell probe exports.

THE HOLE THIS FILE CLOSES
-------------------------
Every other AC2 check stubs ``_run_real_helper_probe`` and therefore
AUTHORS the probe answer it wants to see: the stub invents ``hwnd``,
``title``, ``hwnd_after``, ... whether or not the real PowerShell probe
ever emits them. The plan critic PROVED the hole by execution: with EVERY
new export removed from the probe's output table (and the Python-side
diagnosis left in place) all nine AC2 checks still pass, and a real
drifted run still prints ``read=None re-read=None``.

This file inspects the REAL ``body`` string the REAL test passes to
``_run_real_helper_probe``. The helper is intercepted - its first argument
is recorded and a fixed healthy answer is returned so the real test
proceeds - and the recorded PowerShell is parsed:

  * the probe's OUTPUT TABLE is located (the last ``@{ ... } | ConvertTo-Json``
    block that is not one of the no-foreground-window ``skip`` blocks), and
    its KEY NAMES are read from the table's OWN LINES - never from bare
    words in the body, so a table that merely MENTIONS a key in a comment
    cannot pass;
  * the ``find`` REQUEST offsets and the ``GetForegroundWindow`` CALL
    offsets are located, so the re-read can be required to happen AFTER
    the requests.

CONCRETE MUTATIONS THAT MUST KILL THE CHECKS
(RED at base, GREEN after a correct fix):

  M1 - the critic's missing-export mutant: every new export removed from
       the output table, the Python-side diagnosis left in place.
       Kills: test_the_probe_exports_the_selector_values_it_observes.
  M2 - a re-read placed BEFORE the four requests (all six keys exported).
       Kills: test_the_probe_rereads_the_foreground_after_its_requests.
  M3 - the six key names mentioned in a comment above an unchanged
       five-key table. Kills: the same export check as M1.
  M4 - the six values exported under DIFFERENT names (e.g. ``hwnd2``
       instead of ``hwnd_after``). Kills: the same export check as M1.

No powershell.exe is executed: this is a structural inspection of the
probe source, so the check is deterministic, needs no foreground window
and needs no interactive desktop.
"""

from __future__ import annotations

import importlib.util
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

_UIA_TEST = Path(__file__).resolve().parent / "test_uia_refs_actions.py"

#: The output table EXACTLY as it stands at the base revision, pinned here
#: so the parser can be proved against the known base body (a parser bug
#: must not be able to masquerade as a RED).
_BASE_TABLE_LITERAL = """@{
  owner = $owner
  hwnd_wrong = (Count-Of $hwndWrong)
  hwnd_right = (Count-Of $hwndRight)
  title_wrong = (Count-Of $titleWrong)
  title_right = (Count-Of $titleRight)
} | ConvertTo-Json -Compress"""

#: The base table's five key names.
_BASE_KEYS = frozenset({"owner", "hwnd_wrong", "hwnd_right", "title_wrong", "title_right"})

#: The key names the output table must carry: the six selector values the
#: probe observes (the read and the re-read) plus the four counts.
_REQUIRED_TABLE_KEYS = frozenset(
    {
        "hwnd",
        "owner",
        "title",
        "hwnd_after",
        "owner_after",
        "title_after",
        "hwnd_wrong",
        "hwnd_right",
        "title_wrong",
        "title_right",
    }
)

#: A healthy probe answer, returned to the real test so it proceeds. It
#: carries every key a corrected probe exports, so the real test's own
#: assertions are satisfied and the recorded body is the only thing this
#: file judges.
_HEALTHY_ANSWER = {
    "hwnd": 200490,
    "owner": "explorer.exe",
    "title": "Files",
    "hwnd_after": 200490,
    "owner_after": "explorer.exe",
    "title_after": "Files",
    "hwnd_wrong": 0,
    "hwnd_right": 1,
    "title_wrong": 0,
    "title_right": 1,
}

#: A hashtable-literal key assignment at the start of a line.
_KEY_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*=")
#: A ``skip`` key (the no-foreground-window early exits).
_SKIP_KEY_RE = re.compile(r"\bskip\b\s*=", re.IGNORECASE)
#: A ``ConvertTo-Json`` call.
_JSON_RE = re.compile(r"ConvertTo-Json", re.IGNORECASE)
#: A ``find`` REQUEST: ``Invoke-Request (Probe-Request 'find' ...)``.
_REQUEST_RE = re.compile(r"Invoke-Request\s*\(\s*Probe-Request\s*['\"]find['\"]", re.IGNORECASE)
#: A CALL of the foreground-window API. The literal alone is not enough:
#: the base body's skip REASON mentions "GetForegroundWindow" in a string.
_FG_CALL_RE = re.compile(r"GetForegroundWindow\s*\(")
#: A helper function definition.
_FUNCTION_RE = re.compile(r"(?m)^[ \t]*function[ \t]+([A-Za-z_][A-Za-z0-9_]*)")


@dataclass(frozen=True)
class _Table:
    """The probe's output table, located inside a recorded body."""

    masked: str
    text: str
    start: int
    end: int
    keys: tuple[str, ...]

    @property
    def key_set(self) -> set[str]:
        return set(self.keys)


def _blank(segment: str) -> str:
    """The segment with every character but the newlines replaced by a space."""
    return "".join(char if char == "\n" else " " for char in segment)


def _mask(body: str) -> tuple[str, str]:
    """Return two views of the PowerShell body.

    ``masked`` blanks comments and string literals (content AND quotes),
    so a word that only occurs inside a comment or inside a string cannot
    be mistaken for code - the base body's skip REASON mentions
    "GetForegroundWindow" in a string and must not read as a call.

    ``text`` blanks comments but KEEPS string literals, so a quoted
    literal such as ``'find'`` stays recognisable.

    Both views keep the body's length and line structure, so an offset in
    a view is the same offset in the body."""
    masked: list[str] = []
    text: list[str] = []
    index = 0
    size = len(body)
    while index < size:
        char = body[index]
        if char == "#":
            stop = body.find("\n", index)
            stop = size if stop < 0 else stop
            masked.append(_blank(body[index:stop]))
            text.append(_blank(body[index:stop]))
            index = stop
        elif body.startswith("<#", index):
            stop = body.find("#>", index)
            stop = size if stop < 0 else stop + 2
            masked.append(_blank(body[index:stop]))
            text.append(_blank(body[index:stop]))
            index = stop
        elif char in "'\"":
            stop = index + 1
            while stop < size:
                if body[stop] == char:
                    if char == "'" and body[stop + 1 : stop + 2] == "'":
                        stop += 2
                        continue
                    stop += 1
                    break
                if char == '"' and body[stop] == "`":
                    stop += 2
                    continue
                stop += 1
            masked.append(_blank(body[index:stop]))
            text.append(body[index:stop])
            index = stop
        else:
            masked.append(char)
            text.append(char)
            index += 1
    return "".join(masked), "".join(text)


def _match_brace(masked: str, start: int) -> int | None:
    """The offset of the ``}`` closing the ``{`` at ``start``."""
    depth = 0
    for position in range(start, len(masked)):
        char = masked[position]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return position
    return None


def _hashtable_blocks(masked: str) -> list[tuple[int, int]]:
    """The offsets of every ``@{ ... }`` hashtable literal in the body."""
    blocks: list[tuple[int, int]] = []
    index = 0
    while True:
        start = masked.find("@{", index)
        if start < 0:
            return blocks
        end = _match_brace(masked, start + 1)
        if end is None:
            blocks.append((start, len(masked)))
            return blocks
        blocks.append((start, end))
        index = end + 1


def _table_keys(masked: str, start: int, end: int) -> tuple[str, ...]:
    """The key names of a hashtable literal, read from its OWN LINES.

    A key is a line of the form ``name = ...`` inside the block. The
    masked view is used, so a commented-out line and a line inside a
    string cannot read as a key."""
    keys: list[str] = []
    for line in masked[start : end + 1].split("\n"):
        stripped = line.strip()
        if stripped.startswith("@{"):
            stripped = stripped[2:].strip()
        match = _KEY_RE.match(stripped)
        if match is not None:
            keys.append(match.group(1))
    return tuple(keys)


def _locate_output_table(body: str) -> _Table | None:
    """The probe's OUTPUT TABLE.

    The probe's answer is the LAST JSON it prints, so the table is found
    among the hashtable literals that are converted to JSON. The
    no-foreground-window ``skip`` blocks are excluded, and the LAST
    remaining candidate that carries the ``owner`` key wins (the owner's
    key is how the output table is told apart from the skip blocks);
    when no candidate carries it, the last candidate is used so the
    missing key is reported instead of a parse failure."""
    masked, text = _mask(body)
    json_offsets = [match.start() for match in _JSON_RE.finditer(masked)]
    candidates: list[tuple[int, int]] = []
    for start, end in _hashtable_blocks(masked):
        if _SKIP_KEY_RE.search(masked[start : end + 1]):
            continue
        if not any(offset > end for offset in json_offsets):
            continue
        candidates.append((start, end))
    if not candidates:
        return None
    with_owner = [pair for pair in candidates if "owner" in _table_keys(masked, *pair)]
    start, end = with_owner[-1] if with_owner else candidates[-1]
    return _Table(masked, text, start, end, _table_keys(masked, start, end))


def _function_wrapped_reread(masked: str, text: str, last_request: int) -> bool:
    """True when a helper FUNCTION that reads the foreground window is
    CALLED after the last request.

    The re-read is then after the requests even though the
    ``GetForegroundWindow`` call itself sits inside the function body."""
    for match in _FUNCTION_RE.finditer(masked):
        name = match.group(1)
        body_start = masked.find("{", match.end())
        if body_start < 0:
            continue
        end = _match_brace(masked, body_start)
        if end is None:
            continue
        if not _FG_CALL_RE.search(masked[body_start : end + 1]):
            continue
        for call in re.finditer(r"\b" + re.escape(name) + r"\b", text):
            if call.start() <= last_request:
                continue
            if re.search(r"\bfunction\b", text[max(0, call.start() - 40) : call.start()]):
                continue
            return True
    return False


def _capture_probe_body(monkeypatch, module, tmp_path) -> str:
    """Record the REAL body the REAL test hands to the probe helper.

    The helper is replaced by a recorder that stores its first argument
    and answers a fixed healthy probe answer, so the real test proceeds
    without powershell.exe and without a foreground window."""
    captured: dict[str, str] = {}

    def _recorder(*args, **kwargs):
        body = args[0] if args else kwargs.get("body")
        captured["body"] = body if isinstance(body, str) else ""
        return dict(_HEALTHY_ANSWER)

    monkeypatch.setattr(module, "_run_real_helper_probe", _recorder)
    try:
        module.test_process_filter_applies_in_hwnd_and_title_branches(tmp_path)
    except (Exception, pytest.fail.Exception, pytest.skip.Exception):
        pass
    return captured.get("body", "")


@pytest.fixture()
def uia_module():
    """The real UIA test module, loaded from THIS tree by path (the file
    the fix edits) under a unique name."""
    spec = importlib.util.spec_from_file_location("i169_uia_probe_export_under_test", _UIA_TEST)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    loaded = Path(module.__file__).resolve()
    assert loaded == _UIA_TEST.resolve(), f"the loaded UIA test module is not the tree under test: {loaded}"
    return module


def _require_table(body: str) -> _Table:
    """The recorded body's output table, with tagged failures."""
    assert body, (
        "issue #169 (AC2): the real test never handed a probe body to "
        "_run_real_helper_probe - the probe source cannot be inspected"
    )
    table = _locate_output_table(body)
    assert table is not None, (
        "issue #169 (AC2): no output table found in the real probe body - "
        "the probe must end with a hashtable literal converted to JSON"
    )
    return table


# ---------------------------------------------------------------------------
# DISCRIMINATING - the REAL probe must export and re-read what it observes
# ---------------------------------------------------------------------------


def test_the_probe_exports_the_selector_values_it_observes(monkeypatch, uia_module, tmp_path):
    """The probe's OUTPUT TABLE must carry the selector values it observes:
    ``hwnd``, ``owner``, ``title`` (the read) and ``hwnd_after``,
    ``owner_after``, ``title_after`` (the re-read), next to the four
    counts.

    RED at base, GREEN after a correct fix. The mutation that must kill
    it is the CRITIC'S MISSING-EXPORT MUTANT: every new export removed
    from the output table while the Python-side diagnosis is left in
    place - every other AC2 check still passes there, because they stub
    the probe answer. The same check also kills a table that only
    MENTIONS the six names in a comment above an unchanged five-key
    table, and a table that exports the values under DIFFERENT names
    (e.g. ``hwnd2`` instead of ``hwnd_after``): the assertion is made on
    the table's OWN KEY LINES, not on words that occur anywhere in the
    body."""
    table = _require_table(_capture_probe_body(monkeypatch, uia_module, tmp_path))

    missing = sorted(_REQUIRED_TABLE_KEYS - table.key_set)
    assert not missing, (
        "issue #169 (AC2): the probe's output table does not export the "
        f"selector values it observes - missing key(s): {missing!r}. The "
        f"table's key lines are {table.keys!r}. A probe that never exports "
        "hwnd / title / owner (and their re-reads) reports read=None "
        "re-read=None on a real drifted run."
    )


def test_the_probe_rereads_the_foreground_after_its_requests(monkeypatch, uia_module, tmp_path):
    """The probe must re-read the foreground window AFTER it issues the
    four ``find`` requests.

    RED at base, GREEN after a correct fix. The mutation that must kill
    it is a RE-READ PLACED BEFORE THE REQUESTS (with all six values
    exported): the probe then reports the window it saw before the
    requests, which is exactly the stale reading the fix exists to
    eliminate. The re-read is identified by POSITION - a
    ``GetForegroundWindow`` CALL after the last request - and never by a
    variable name, so any spelling of the re-read is accepted."""
    table = _require_table(_capture_probe_body(monkeypatch, uia_module, tmp_path))

    request_offsets = [match.start() for match in _REQUEST_RE.finditer(table.text)]
    assert len(request_offsets) >= 4, (
        "issue #169 (AC2): the real probe body issues fewer than four "
        f"'find' requests - found {len(request_offsets)}"
    )
    last_request = max(request_offsets)

    call_offsets = [match.start() for match in _FG_CALL_RE.finditer(table.masked)]
    rereads = [offset for offset in call_offsets if offset > last_request]
    if not rereads and _function_wrapped_reread(table.masked, table.text, last_request):
        rereads = [last_request]

    assert rereads, (
        "issue #169 (AC2): the real probe never re-reads the foreground "
        "window after its requests - the four 'find' requests run up to "
        f"offset {last_request} and the only GetForegroundWindow call(s) "
        f"sit at {call_offsets!r}, all of them BEFORE the requests. A "
        "probe that reads the foreground once cannot see the window that "
        "the requests actually answered."
    )


# ---------------------------------------------------------------------------
# PRESERVING - the counts and the final JSON conversion survive the fix
# ---------------------------------------------------------------------------


def test_the_probe_output_table_keeps_its_counts(monkeypatch, uia_module, tmp_path):
    """The output table must keep carrying ``owner`` and the four counts
    (``hwnd_wrong``, ``hwnd_right``, ``title_wrong``, ``title_right``),
    and it must stay the FINAL ``ConvertTo-Json`` of the body.

    GREEN at base and GREEN after a correct fix: a fix that exported the
    six selector values but dropped the counts (or moved the JSON
    conversion off the table) would break the real test's own
    assertions, so this row pins the shape the fix must preserve."""
    table = _require_table(_capture_probe_body(monkeypatch, uia_module, tmp_path))

    missing = sorted(_BASE_KEYS - table.key_set)
    assert not missing, (
        "issue #169 (AC2): the probe's output table lost key(s) "
        f"{missing!r} - the owner and the four counts must survive the "
        f"export fix; the table's key lines are {table.keys!r}"
    )

    json_offsets = [match.start() for match in _JSON_RE.finditer(table.masked)]
    after_table = [offset for offset in json_offsets if offset > table.start]
    assert len(after_table) == 1 and after_table[0] > table.end, (
        "issue #169 (AC2): the probe's output table is not the FINAL "
        f"ConvertTo-Json of the body - {len(after_table)} conversion(s) "
        f"follow the table at {after_table!r}. The table must be the last "
        "JSON the probe emits."
    )


# ---------------------------------------------------------------------------
# SANITY - the parser itself is pinned against the known base body
# ---------------------------------------------------------------------------


def test_the_parser_locates_the_output_table_at_base(monkeypatch, uia_module, tmp_path):
    """The parser must find the output table and read the base table's
    five key names off its own lines.

    GREEN at base and GREEN after a correct fix. The base table is
    pinned as a literal in this file, so the parser's behaviour is
    proved against the known base body (a parser bug cannot masquerade
    as a RED), while the LIVE table found in the recorded body must
    still carry those five keys - at base it carries exactly them, and
    after the export fix it carries them plus the six new ones."""
    pinned = _locate_output_table(_BASE_TABLE_LITERAL)
    assert pinned is not None, (
        "issue #169 (AC2): the parser does not find the pinned base output "
        "table - the table locator is broken"
    )
    assert pinned.key_set == set(_BASE_KEYS), (
        "issue #169 (AC2): the parser reads the wrong key names off the "
        f"pinned base output table - got {sorted(pinned.key_set)!r}, "
        f"expected {sorted(_BASE_KEYS)!r}"
    )

    live = _require_table(_capture_probe_body(monkeypatch, uia_module, tmp_path))
    assert _BASE_KEYS <= live.key_set, (
        "issue #169 (AC2): the live output table lost key(s) "
        f"{sorted(_BASE_KEYS - live.key_set)!r} - the owner and the four "
        f"counts must survive; the table's key lines are {live.keys!r}"
    )
