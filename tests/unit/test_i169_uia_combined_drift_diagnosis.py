"""Issue #169 AC2 (review round): when BOTH selectors' positive controls are
absent, the drift diagnosis must still NAME the title observed at each read.

The real check (``tests/unit/test_uia_refs_actions.py::
test_process_filter_applies_in_hwnd_and_title_branches``) evaluates the HWND
positive control before the TITLE one. When the foreground window vanished or
focus moved - the COMMON drift case, and the one the issue's AC2 names - BOTH
controls are absent, so the HWND diagnosis fired and the observed titles were
left in the raw probe answer alone. AC2 requires a diagnosis naming the title
observed at each read, and this repository's own standard (the ``_prose``
helper in ``tests/unit/test_i169_uia_live_export_shape.py``) is explicit that
"reprinting the probe answer is not naming them".

The check is DETERMINISTIC: it drives the REAL test function with the probe
helper stubbed to that seam and inspects the outcome the real function
produces. The stub answers the four counts by KEY PATTERN (a key naming a
wrong-process request answers the wrong count, a key naming a right-process
request answers the right count, an hwnd/title qualifier picks the branch), so
the check does not depend on the key names the probe uses. The titles are
distinctive literals, so a diagnosis that NAMES either reading is observable.

RED at the head before the review round's fix (the HWND diagnosis named only
the handles): the prose carries no title, so the title-naming assertion
fires. GREEN after it: the HWND diagnosis also names the title observed at
each read, while still naming the observed handles (the C18 standard) and
still crediting neither wrong-process assertion.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

_UIA_TEST = Path(__file__).resolve().parent / "test_uia_refs_actions.py"

#: The title the stubbed probe observed at its first read, and the one it saw
#: at its re-read (the foreground moved to a different window in between).
TITLE_READ = "Files"
TITLE_RE_READ = "Settings"
#: The foreground window handles the stubbed probe observed.
HWND_READ = 4242
HWND_RE_READ = 4243
#: The owner process the stubbed probe observed.
OWNER = "i169-COMBINED-OWNER"

#: The repository's own "prose" standard: a diagnosis must NAME the observed
#: value in the message, and reprinting the probe answer does not count.
_PROSE = re.compile(r"\{[^{}]*\}")


def _prose(text: str) -> str:
    """The message with the probe-answer dump removed."""
    return _PROSE.sub(" ", text)


class _StubAnswer(dict):
    """The stubbed probe answer for the COMBINED drift case.

    Every count is a real entry; every other key is resolved by pattern, so a
    renamed key cannot silently turn the scenario into a different one.
    """

    def __init__(self):
        super().__init__()
        self._counts = {
            "hwnd_wrong": 0,
            "hwnd_right": 0,
            "title_wrong": 0,
            "title_right": 0,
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
            return OWNER
        if "title" in name:
            return TITLE_READ if "after" not in name else TITLE_RE_READ
        if "hwnd" in name or "window" in name:
            return HWND_READ if "after" not in name else HWND_RE_READ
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
    spec = importlib.util.spec_from_file_location(
        "i169_uia_refs_actions_combined_under_test", _UIA_TEST
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _drive(monkeypatch, module, answer, tmp_path) -> tuple[str, str]:
    """Drive the REAL test function with the stubbed probe answer.

    Returns (outcome, text): outcome is "pass", "failure" or "skip" and text
    is the failure message or the skip reason."""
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


def test_combined_drift_diagnosis_names_the_title_observed_at_each_read(
    monkeypatch, uia_module, tmp_path
):
    """Both selectors' positive controls are absent (the foreground window
    vanished or focus moved): the outcome must be a diagnosis that NAMES the
    title observed at each read, not a credit for either wrong-process
    assertion and not a bare dump of the probe answer."""
    answer = _StubAnswer()

    outcome, text = _drive(monkeypatch, uia_module, answer, tmp_path)

    assert outcome == "failure", (
        "issue #169 (AC2, combined drift): the probe did not fail - with "
        "both positive controls absent neither wrong-process assertion may "
        f"be credited (outcome={outcome!r})"
    )
    prose = _prose(text)
    assert TITLE_READ in prose, (
        "issue #169 (AC2, combined drift): the diagnosis does not NAME the "
        f"title observed at the first read ({TITLE_READ!r}): {text!r}"
    )
    assert TITLE_RE_READ in prose, (
        "issue #169 (AC2, combined drift): the diagnosis does not NAME the "
        f"title observed at the re-read ({TITLE_RE_READ!r}): {text!r}"
    )
    assert str(HWND_READ) in prose and str(HWND_RE_READ) in prose, (
        "issue #169 (AC2, combined drift): the diagnosis must still name the "
        f"observed window handles ({HWND_READ}, {HWND_RE_READ}): {text!r}"
    )
    assert "no positive control" in prose, (
        "issue #169 (AC2, combined drift): the outcome is not a drift "
        f"diagnosis: {text!r}"
    )
    assert "read=None" not in prose, (
        "issue #169 (AC2, combined drift): the diagnosis names no observed "
        f"value: {text!r}"
    )
