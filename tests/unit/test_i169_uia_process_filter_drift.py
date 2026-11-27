"""Issue #169 AC2 - a drifted foreground title must produce a drift
diagnosis, not a credited wrong-process assertion.

RED at base, GREEN after the fix: the existing check
``tests/unit/test_uia_refs_actions.py::
test_process_filter_applies_in_hwnd_and_title_branches`` asserts the
wrong-process count BEFORE its own positive control, so when the
foreground title drifts between the probe's single title read and its
find requests the negative is credited for the wrong reason (nothing
matched the title at all) and the run then fails on the positive control
with a message that blames the filter's positive path.

The check is DETERMINISTIC and needs no live foreground window, no
powershell.exe and no real window: it drives the REAL test function with
the probe helper stubbed to AC2's stated seam - "a stubbed probe answer
reports zero elements for both the wrong-process and right-process title
requests" - and inspects the outcome the real function produces.

DISCRIMINATING checks, and the one concrete mutation that kills each:

  test_drifted_title_reports_a_diagnosis_instead_of_crediting_the_negative
      killed by re-ordering the assertions so the positive control is
      evaluated first while the base blame message is kept (the reorder
      without a diagnosis): the reported outcome is still "must answer
      elements, got 0" - it names neither the observed title nor a drift -
      and the title-naming assertion fires.
  test_drifted_foreground_window_reports_a_diagnosis_instead_of_crediting_the_negative
      killed by converting only the TITLE branch and leaving the hwnd
      pair's negative-before-control order alone: the hwnd stub still
      produces the base blame, which names neither the observed window
      nor a drift, and the window-naming assertion fires.

PRESERVING checks (GREEN before the fix and GREEN after it):

  test_healthy_probe_answer_still_passes
      the healthy answer - both branches' positive controls present, both
      negatives zero - must still PASS: a fix that always reports a
      diagnosis would be a false alarm on every run.
  test_a_real_filter_defect_still_blames_the_process_filter
      a genuine filter defect (the wrong-process request DOES answer
      elements while the right-process request answers elements too) must
      still FAIL as a process-filter failure, not as a drift diagnosis.

How the stub answers: the counts are resolved by KEY PATTERN (a key
naming a wrong-process request answers the wrong count, a key naming a
right-process request answers the right count, and an hwnd/title
qualifier picks the branch), so the check does not depend on the key
names the probe uses. The title, the foreground window and the owner
answer DISTINCTIVE SENTINELS: a diagnosis that NAMES the observed title
is therefore observable, while the base answer's repr - which shows only
the real entries - never leaks a sentinel by accident.

Note on what the DISCRIMINATING rows alone do NOT kill: a fix that
reported the diagnosis UNCONDITIONALLY would satisfy both of them. The
PRESERVING rows are what kill it: the healthy answer must still pass, and
a genuine filter defect must still be reported as a filter failure.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

_UIA_TEST = Path(__file__).resolve().parent / "test_uia_refs_actions.py"

#: The distinctive title the stubbed probe observed. Both the read-time and
#: the answer-time reading carry this stem, so a diagnosis that names
#: EITHER reading is recognised.
TITLE_STEM = "i169-DRIFT-TITLE"
#: The foreground window the stubbed probe observed.
HWND_SENTINEL = "i169-DRIFT-HWND"
#: The owner process the stubbed probe observed.
OWNER_SENTINEL = "i169-DRIFT-OWNER"

#: Vocabulary a drift diagnosis uses. The base failure message ("must
#: answer elements") contains NONE of it, so the base outcome cannot be
#: mistaken for a diagnosis.
_DRIFT_WORDS = re.compile(
    r"drift|no longer|not the same|differ|chang|moved|stale|replac|switch|"
    r"focus|control|selector",
    re.IGNORECASE,
)


class _StubAnswer(dict):
    """The stubbed probe answer.

    The four counts are real entries (so the answer's repr shows them and
    a fix that dumps the whole answer still sees a coherent answer); every
    other key is resolved by pattern, so a renamed key cannot silently
    turn a scenario into a different one.
    """

    def __init__(self, *, hwnd_wrong, hwnd_right, title_wrong, title_right):
        super().__init__()
        self._counts = {
            "hwnd_wrong": hwnd_wrong,
            "hwnd_right": hwnd_right,
            "title_wrong": title_wrong,
            "title_right": title_right,
        }
        self.update(self._counts)

    def _resolve(self, key):
        name = str(key).lower()
        if "skip" in name:
            return None
        if "wrong" in name:
            return self._counts["hwnd_wrong" if "hwnd" in name else "title_wrong"]
        if "right" in name:
            return self._counts["hwnd_right" if "hwnd" in name else "title_right"]
        if "owner" in name or "process" in name:
            return OWNER_SENTINEL
        if "title" in name:
            return TITLE_STEM
        if "hwnd" in name or "window" in name:
            return HWND_SENTINEL
        return None

    def get(self, key, default=None):
        if dict.__contains__(self, key):
            return dict.__getitem__(self, key)
        resolved = self._resolve(key)
        return default if resolved is None else resolved

    def __missing__(self, key):
        resolved = self._resolve(key)
        if resolved is None:
            raise KeyError(key)
        return resolved

    def __contains__(self, key):
        if dict.__contains__(self, key):
            return True
        return self._resolve(key) is not None


@pytest.fixture()
def uia_module():
    """The real UIA test module, loaded from THIS tree by path (the file the
    fix edits) under a unique name."""
    spec = importlib.util.spec_from_file_location("i169_uia_refs_actions_under_test", _UIA_TEST)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _drive(monkeypatch, module, answer, tmp_path) -> tuple[str, str]:
    """Drive the REAL test function with the stubbed probe answer.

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
# DISCRIMINATING - a drifted selector must produce a diagnosis
# ---------------------------------------------------------------------------


def test_drifted_title_reports_a_diagnosis_instead_of_crediting_the_negative(
    monkeypatch, uia_module, tmp_path
):
    """AC2's stated seam: the stubbed probe answer reports ZERO elements for
    both the wrong-process and the right-process TITLE requests, because the
    foreground title no longer matches. The wrong-process assertion must NOT
    be credited for that, and the outcome must be a drift diagnosis naming
    the title that was observed.

    RED at base: the wrong-process assertion is credited (it passes on the
    drifted title) and the run then fails on the positive control with the
    base blame - a message that names neither the observed title nor a
    drift. GREEN after the fix: the reported outcome names the title."""
    answer = _StubAnswer(hwnd_wrong=0, hwnd_right=1, title_wrong=0, title_right=0)

    outcome, text = _drive(monkeypatch, uia_module, answer, tmp_path)

    assert outcome != "pass", (
        "issue #169 (AC2): the drifted-title probe PASSED - the "
        "wrong-process assertion was credited although its own positive "
        "control answered nothing (the foreground title no longer matches)"
    )
    assert TITLE_STEM in text, (
        "issue #169 (AC2): the drifted-title outcome does not NAME the "
        f"foreground title that was observed ({TITLE_STEM}): {outcome}: "
        f"{text!r}"
    )
    assert _DRIFT_WORDS.search(text), (
        "issue #169 (AC2): the drifted-title outcome does not report a "
        f"drift diagnosis - it blames the filter's positive path "
        f"instead: {outcome}: {text!r}"
    )


def test_drifted_foreground_window_reports_a_diagnosis_instead_of_crediting_the_negative(
    monkeypatch, uia_module, tmp_path
):
    """The hwnd-branch sibling the issue names: the same shape one branch
    over. The stubbed answer reports ZERO elements for both the
    wrong-process and the right-process HWND requests (the foreground
    window moved), while the TITLE branch is healthy - so the outcome must
    be a drift diagnosis naming the foreground window, not the base blame
    on the filter's positive path.

    RED at base: the hwnd positive control fires the base blame, which
    names neither the observed window nor a drift. GREEN after the fix."""
    answer = _StubAnswer(hwnd_wrong=0, hwnd_right=0, title_wrong=0, title_right=1)

    outcome, text = _drive(monkeypatch, uia_module, answer, tmp_path)

    assert outcome != "pass", (
        "issue #169 (AC2): the drifted-foreground-window probe PASSED - the "
        "hwnd wrong-process assertion was credited although its own "
        "positive control answered nothing"
    )
    assert HWND_SENTINEL in text or OWNER_SENTINEL in text, (
        "issue #169 (AC2): the drifted-foreground-window outcome does not "
        f"NAME the foreground window that was observed ({HWND_SENTINEL} / "
        f"{OWNER_SENTINEL}): {outcome}: {text!r}"
    )
    assert _DRIFT_WORDS.search(text), (
        "issue #169 (AC2): the drifted-foreground-window outcome does not "
        "report a drift diagnosis - it blames the filter's positive path "
        f"instead: {outcome}: {text!r}"
    )


# ---------------------------------------------------------------------------
# PRESERVING - the healthy path and a genuine filter defect are unaffected
# ---------------------------------------------------------------------------


def test_healthy_probe_answer_still_passes(monkeypatch, uia_module, tmp_path):
    """The healthy answer - both branches' positive controls present, both
    wrong-process counts zero - must still PASS. A fix that reports a
    diagnosis unconditionally would be a false alarm on every run."""
    answer = _StubAnswer(hwnd_wrong=0, hwnd_right=1, title_wrong=0, title_right=1)

    outcome, text = _drive(monkeypatch, uia_module, answer, tmp_path)

    assert outcome == "pass", (
        "issue #169 (AC2): the healthy probe answer must still pass the "
        f"process-filter check, got {outcome}: {text!r}"
    )


def test_a_real_filter_defect_still_blames_the_process_filter(monkeypatch, uia_module, tmp_path):
    """A GENUINE filter defect - the wrong-process title request DOES answer
    elements while the right-process request answers elements too - must
    still be reported as a process-filter failure, not as a drift
    diagnosis: nothing drifted there."""
    answer = _StubAnswer(hwnd_wrong=0, hwnd_right=1, title_wrong=1, title_right=2)

    outcome, text = _drive(monkeypatch, uia_module, answer, tmp_path)

    assert outcome == "failure", (
        "issue #169 (AC2): a genuine process-filter defect must still fail "
        f"the check, got {outcome}: {text!r}"
    )
    assert "filter" in text.lower(), (
        "issue #169 (AC2): a genuine process-filter defect must be reported "
        f"as a filter failure, got: {text!r}"
    )
