"""Application grader qualification (issue #160, 4B).

Three ledgers (live, frozen, graded) with freeze-before-unblind ordering, a
pass/fail/abstain verdict per case, and a second-verifier bundle check that
rejects altered or incomplete graded bundles.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

__all__ = ["Case", "Ledger", "NotFrozen", "grade", "GraderBundle", "verify_bundle"]


class NotFrozen(Exception):
    """Raised when unblind is attempted before the ledger is frozen."""


@dataclass
class Case:
    case_id: str
    label: str
    required_witnesses: list[str] = field(default_factory=list)


class Ledger:
    """A qualification ledger. ``unblind`` is only legal after ``freeze``."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._frozen = False
        self._unblinded = False

    def freeze(self) -> None:
        self._frozen = True

    def unblind(self) -> None:
        if not self._frozen:
            raise NotFrozen(f"ledger {self.name} must be frozen before unblind")
        self._unblinded = True

    @property
    def frozen(self) -> bool:
        return self._frozen

    @property
    def unblinded(self) -> bool:
        return self._unblinded


def grade(case: Case, observed_witnesses: list[str], durable_result: Any,
          sibling_intact: bool) -> str:
    """Return "pass", "fail", or "abstain" for one case.

    Abstain when a required witness is missing (the case cannot be judged).
    Pass requires a durable result and an intact sibling. Fail otherwise.
    """
    missing = [w for w in case.required_witnesses if w not in observed_witnesses]
    if missing:
        return "abstain"
    if sibling_intact and durable_result is not None:
        return "pass"
    return "fail"


@dataclass
class GraderBundle:
    records: list[dict[str, Any]]
    seal: str = ""

    def __post_init__(self) -> None:
        if not self.seal:
            self.seal = _seal(self.records)


def _seal(records: list[dict[str, Any]]) -> str:
    canonical = json.dumps(records, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_bundle(bundle: GraderBundle) -> bool:
    """Second-verifier check: reject altered or incomplete bundles."""
    if not bundle.records:
        return False
    return _seal(bundle.records) == bundle.seal
