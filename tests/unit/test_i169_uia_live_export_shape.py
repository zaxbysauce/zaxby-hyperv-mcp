"""Issue #169 AC2 - the LIVE export shape of the UIA process-filter probe.

RED at base, GREEN after a correct fix. The frozen check
``tests/unit/test_i169_uia_process_filter_drift.py`` drives the real test
function with a GENEROUS stub: its ``_StubAnswer`` invents a value for ANY
key whose name contains "title", "hwnd" or "owner". That stub therefore
cannot see a probe that never exports those values at all - it answers the
pattern-match instead of the missing key.

These checks close that hole. They drive the SAME real test function
(``tests/unit/test_uia_refs_actions.py::
test_process_filter_applies_in_hwnd_and_title_branches``, loaded by path)
with PLAIN dict answers shaped like a LIVE probe answer - the counts plus
the exported selector values:

    hwnd, owner, title, hwnd_after, owner_after, title_after

A plain dict is an ordinary ``dict``: a key the live probe does not export
is simply ABSENT, so a diagnosis that reads a missing key shows ``None``
and is caught by the "read=None" assertions below.

DISCRIMINATING checks, and the one concrete mutation that kills each:

  test_live_shaped_title_drift_names_the_observed_values
      killed by re-ordering the assertions (positive control first) while
      keeping the base blame message and NOT exporting the observed title
      values: the outcome still says "must answer elements" and names
      neither "Files" nor "Settings" - the naming assertion fires.

  test_live_shaped_vanished_window_is_diagnosed_with_its_handle
      killed by converting only the TITLE branch and leaving the hwnd pair
      alone (or by reporting the diagnosis without the observed handle):
      the outcome still blames the filter's positive path and names no
      window - the diagnosis assertion fires.

  test_a_negative_right_process_count_is_a_helper_failure_not_drift
      DISCRIMINATING (RED at base): a right-process count below 0 is the
      PowerShell ``Count-Of`` helper's code for a null or failed frame
      (-1 / -2) - a HELPER failure, not an absent positive control and not
      foreground drift. The base treats the -1 as a zero count and blames
      the filter's positive path ("must answer elements, got -1"), naming
      no helper failure at all, so it misattributes the helper failure.
      Killed by a fix that reports the -1 as drift, or as a filter verdict.

PRESERVING checks (GREEN before the fix and GREEN after it):

  test_live_shaped_healthy_answer_still_passes
      a healthy live-shaped answer (both positive controls present, both
      negatives zero) must still PASS - a diagnosis on every run would be a
      false alarm.
  test_live_shaped_genuine_filter_defect_still_blames_the_filter
      a GENUINE filter defect (the wrong-process request DOES answer
      elements while the right-process request answers elements too) must
      still FAIL as a process-filter failure, not as a drift diagnosis.

Why plain dicts matter: the frozen stub resolves every unknown key by
pattern, so a probe that never exports ``title`` still answers the frozen
stub's sentinel and the frozen check passes. These answers are ordinary
dicts, so the export keys are exactly the keys the live probe writes.

Why the PROSE rule matters: a diagnosis that only reprints the whole probe
answer has not NAMED the observed values. The naming assertions therefore
look at the prose only (the probe-answer dump is removed before the search),
so "dump the answer" cannot stand in for "name the observed title / handle".
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

_UIA_TEST = Path(__file__).resolve().parent / "test_uia_refs_actions.py"

#: The foreground window handle the probe observed at the read (and the one
#: it re-reads after the requests). 0x30F2A == 200490.
_HWND = 0x30F2A
_HWND_HEX = "30f2a"
_HWND_DEC = str(_HWND)

#: The window title observed at the read, and the one observed at answer
#: time (the drift).
_TITLE = "Files"
_TITLE_AFTER = "Settings"

#: Vocabulary a DIAGNOSIS uses. The base failure messages ("must answer
#: elements", "must answer NO elements") contain NONE of it, so the base
#: outcome cannot be mistaken for a diagnosis.
_DIAGNOSIS_WORDS = re.compile(
    r"positive control|drift|no longer|not the same|changed|moved|vanish|"
    r"gone|absent|not present|stale|replac|switch|foreground",
    re.IGNORECASE,
)

#: Vocabulary a HELPER-FAILURE report uses. The base messages contain none
#: of it: they blame the filter's positive path instead.
_HELPER_WORDS = re.compile(
    r"helper|uncertain|inconclusive|undetermined|unknown|could not|couldn't|"
    r"cannot determine|can't determine|null frame|failed frame",
    re.IGNORECASE,
)

#: Negations that cancel a drift mention ("NOT foreground drift" is not a
#: claim of drift).
_NEGATIONS = (
    "not ",
    "no ",
    "never ",
    "rather than",
    "instead of",
    "cannot ",
    "can't ",
    "isn't",
    "is not",
)


def _claims_drift(text: str) -> bool:
    """True when the text asserts foreground DRIFT as its diagnosis.

    A qualified mention ("not foreground drift", "rather than drift") is not
    a claim, so a negation in the same clause cancels it."""
    lowered = text.lower()
    for match in re.finditer(r"drift", lowered):
        clause = lowered[max(0, match.start() - 60) : match.start()]
        if not any(negation in clause for negation in _NEGATIONS):
            return True
    return False


def _prose(text: str) -> str:
    """The outcome text WITHOUT the probe-answer dump.

    A diagnosis that merely dumps the whole probe answer has not NAMED the
    observed values - it has reprinted them. The naming assertions look at
    the prose only, so "dump the answer" cannot stand in for "name the
    observed title / handle"."""
    return re.sub(r"\{[^{}]*\}", " ", text)


@pytest.fixture()
def uia_module():
    """The real UIA test module, loaded from THIS tree by path (the file the
    fix edits) under a unique name."""
    spec = importlib.util.spec_from_file_location("i169_uia_live_export_shape", _UIA_TEST)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    loaded = Path(module.__file__).resolve()
    assert loaded == _UIA_TEST.resolve(), f"the loaded UIA test module is not the tree under test: {loaded}"
    return module


def _live_answer(**overrides) -> dict:
    """A PLAIN dict shaped like a live probe answer: the four counts plus the
    exported selector values (the read and the re-read)."""
    answer = {
        "hwnd": _HWND,
        "owner": "explorer.exe",
        "title": _TITLE,
        "hwnd_after": _HWND,
        "owner_after": "explorer.exe",
        "title_after": _TITLE,
        "hwnd_wrong": 0,
        "hwnd_right": 1,
        "title_wrong": 0,
        "title_right": 1,
    }
    answer.update(overrides)
    assert type(answer) is dict, "the probe answer must be an ordinary dict"
    return answer


def _drive(monkeypatch, module, answer, tmp_path) -> tuple[str, str]:
    """Drive the REAL test function with the probe answer.

    Returns (outcome, text): outcome is "pass", "failure" or "skip" and
    text is the failure message or the skip reason."""
    monkeypatch.setattr(module, "_run_real_helper_probe", lambda *args, **kwargs: answer)
    try:
        module.test_process_filter_applies_in_hwnd_and_title_branches(tmp_path)
    except AssertionError as exc:
        return "failure", str(exc)
    except pytest.fail.Exception as exc:  # pytest.fail(...)
        return "failure", str(exc)
    except pytest.skip.Exception as exc:  # pytest.skip(...)
        return "skip", str(exc)
    return "pass", ""


# ---------------------------------------------------------------------------
# PRESERVING - the healthy path and a genuine filter defect are unaffected
# ---------------------------------------------------------------------------


def test_live_shaped_healthy_answer_still_passes(monkeypatch, uia_module, tmp_path):
    """A healthy LIVE-shaped answer - both branches' positive controls
    present, both wrong-process counts zero, the observed selector values
    exported - must still PASS.

    GREEN at base (the base ignores the exported values) and GREEN after a
    correct fix (the positive controls are present, so nothing is
    diagnosed)."""
    answer = _live_answer()

    outcome, text = _drive(monkeypatch, uia_module, answer, tmp_path)

    assert outcome == "pass", (
        "issue #169 (AC2): the healthy live-shaped probe answer must still "
        f"pass the process-filter check, got {outcome}: {text!r}"
    )


def test_live_shaped_genuine_filter_defect_still_blames_the_filter(monkeypatch, uia_module, tmp_path):
    """A GENUINE filter defect - the wrong-process title request DOES answer
    elements while the right-process request answers elements too - must
    still FAIL as a process-filter failure, not as a drift diagnosis:
    nothing drifted there.

    GREEN at base and GREEN after a correct fix."""
    answer = _live_answer(title_wrong=1, title_right=2)

    outcome, text = _drive(monkeypatch, uia_module, answer, tmp_path)

    assert outcome == "failure", (
        "issue #169 (AC2): a genuine process-filter defect must still fail "
        f"the check, got {outcome}: {text!r}"
    )
    assert "filter" in text.lower(), (
        "issue #169 (AC2): a genuine process-filter defect must be reported "
        f"as a filter failure, got: {text!r}"
    )
    assert "positive control" not in text.lower(), (
        "issue #169 (AC2): a genuine process-filter defect must be reported "
        "as a FILTER failure, not as an absent-positive-control diagnosis "
        f"(the positive control WAS present): {outcome}: {text!r}"
    )
    assert not _claims_drift(text), (
        "issue #169 (AC2): a genuine process-filter defect must not be "
        f"reported as foreground drift: {outcome}: {text!r}"
    )


# ---------------------------------------------------------------------------
# DISCRIMINATING - a drifted selector must produce a diagnosis
# ---------------------------------------------------------------------------


def test_live_shaped_title_drift_names_the_observed_values(monkeypatch, uia_module, tmp_path):
    """AC2's stated seam with a LIVE-shaped answer: the foreground title no
    longer matches, so BOTH title requests answer no elements
    (``title_wrong == 0`` and ``title_right == 0``) while the hwnd branch is
    healthy. The wrong-process assertion must NOT be credited for that, and
    the outcome must be a diagnosis naming the title observed at EACH read
    ("Files" at the read, "Settings" at answer time).

    RED at base: the wrong-process assertion is credited (it passes on the
    drifted title) and the run then fails on the positive control with the
    base blame - a message that names neither observed title. GREEN after a
    correct fix: the outcome names both readings and says there was no
    positive control."""
    answer = _live_answer(title=_TITLE, title_after=_TITLE_AFTER, title_wrong=0, title_right=0)

    outcome, text = _drive(monkeypatch, uia_module, answer, tmp_path)

    assert outcome == "failure", (
        "issue #169 (AC2): the drifted-title probe PASSED - the wrong-process "
        "assertion was credited although its own positive control answered "
        "nothing (the foreground title no longer matches)"
    )
    assert _TITLE in _prose(text) and _TITLE_AFTER in _prose(text), (
        "issue #169 (AC2): the drifted-title outcome does not NAME the title "
        f"observed at each read ({_TITLE!r} at the read, {_TITLE_AFTER!r} at "
        f"answer time) in its diagnosis - reprinting the probe answer is "
        f"not naming them: {outcome}: {text!r}"
    )
    assert _DIAGNOSIS_WORDS.search(text), (
        "issue #169 (AC2): the drifted-title outcome does not report a "
        "diagnosis (no positive control for the title selector) - it blames "
        f"the filter's positive path instead: {outcome}: {text!r}"
    )
    assert "read=None" not in text, (
        "issue #169 (AC2): the drifted-title outcome read a title the live "
        "probe never exported (read=None) - the live probe must export the "
        f"title observed at each read: {outcome}: {text!r}"
    )


def test_live_shaped_vanished_window_is_diagnosed_with_its_handle(monkeypatch, uia_module, tmp_path):
    """The hwnd-branch sibling the issue names: the foreground window
    VANISHED (the right-process hwnd request answered nothing, and the
    re-read reports no window) while the title branch is healthy. The
    outcome must be a diagnosis naming the observed window - never the base
    blame on the filter's positive path.

    RED at base: the hwnd positive control fires the base blame, which
    reports no diagnosis and names no window. GREEN after a correct fix."""
    answer = _live_answer(hwnd_after=0, owner_after="", title_after="", hwnd_right=0)

    outcome, text = _drive(monkeypatch, uia_module, answer, tmp_path)

    assert outcome == "failure", (
        "issue #169 (AC2): the vanished-window probe PASSED - the hwnd "
        "wrong-process assertion was credited although its own positive "
        "control answered nothing"
    )
    assert _DIAGNOSIS_WORDS.search(text), (
        "issue #169 (AC2): the vanished-window outcome does not report a "
        "diagnosis (no positive control for the hwnd selector) - it blames "
        f"the filter's positive path instead: {outcome}: {text!r}"
    )
    assert _HWND_HEX in _prose(text).lower() or _HWND_DEC in _prose(text), (
        "issue #169 (AC2): the vanished-window outcome does not NAME the "
        f"foreground window it observed (hwnd {_HWND_HEX} / {_HWND_DEC}) in "
        "its diagnosis - reprinting the probe answer is not naming it: "
        f"{outcome}: {text!r}"
    )
    assert "read=None" not in text, (
        "issue #169 (AC2): the vanished-window outcome read a window handle "
        "the live probe never exported (read=None) - the live probe must "
        f"export the observed handle: {outcome}: {text!r}"
    )


def test_a_negative_right_process_count_is_a_helper_failure_not_drift(monkeypatch, uia_module, tmp_path):
    """A right-process count BELOW 0 is the PowerShell ``Count-Of`` helper's
    code for a null frame (-1) or a failed frame (-2): the probe could not
    count the elements at all. It is a HELPER failure - not an absent
    positive control and not foreground drift - and the outcome must report
    it as such.

    DISCRIMINATING (RED at base): the base treats the -1 as a zero count and
    blames the filter's positive path ("must answer elements, got -1") - it
    names no helper failure at all, so the helper failure is misattributed
    to the filter. GREEN after a correct fix: the outcome reports the
    helper failure (and does not claim foreground drift)."""
    answer = _live_answer(title_right=-1)

    outcome, text = _drive(monkeypatch, uia_module, answer, tmp_path)

    assert outcome == "failure", (
        "issue #169 (AC2): a helper failure (a negative right-process count) "
        f"must still fail the check, got {outcome}: {text!r}"
    )
    assert _HELPER_WORDS.search(text), (
        "issue #169 (AC2): a negative right-process count (-1/-2) is the "
        "probe's Count-Of helper reporting a null or failed frame - the "
        "outcome must report a HELPER failure, not blame the filter's "
        f"positive path: {outcome}: {text!r}"
    )
    assert not _claims_drift(text), (
        "issue #169 (AC2): a negative right-process count is a helper "
        "failure, NOT foreground drift - the outcome must not claim the "
        f"foreground drifted: {outcome}: {text!r}"
    )
    assert "-1" in text, (
        "issue #169 (AC2): the outcome must report the observed count (-1) "
        f"it could not interpret: {outcome}: {text!r}"
    )
