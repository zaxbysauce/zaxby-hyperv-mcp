"""Measurement gate (issue #160, 4C).

Journey/offer/leg/worker/allocation identifiers, terminal outcome per offer
(including zero-success workers), full-deadline charging for unsuccessful
offers, completion-only vs all-offer distributions, nearest-rank p95, a paired
whole-block bootstrap, and the promotion gate.
"""
from __future__ import annotations

import math
import random
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field

__all__ = [
    "Offer", "all_offer_latency", "nearest_rank_p95", "promote",
    "new_id", "JourneyLedger", "block_bootstrap",
]

_UNSUCCESSFUL = {"refused", "cancel", "cancelled", "timeout", "missing_readback", "error"}


@dataclass
class Offer:
    outcome: str
    latency_s: float | None = None
    worker: str = ""
    journey: str = ""


def all_offer_latency(offers: Iterable[Offer], deadline_s: float) -> list[float]:
    """Charge the full deadline to every unsuccessful offer; keep correct latencies."""
    out: list[float] = []
    for o in offers:
        if o.outcome == "correct" and o.latency_s is not None:
            out.append(float(o.latency_s))
        else:
            out.append(float(deadline_s))
    return out


def nearest_rank_p95(samples: Iterable[float]) -> float:
    """Nearest-rank 95th percentile: rank = ceil(0.95 * N), 1-indexed."""
    s = sorted(float(x) for x in samples)
    n = len(s)
    if n == 0:
        raise ValueError("empty sample")
    rank = max(1, math.ceil(0.95 * n))
    return s[rank - 1]


def promote(shared_throughput: float, p95_ratio: float, vm_minutes_ratio: float) -> bool:
    """Promotion gate: >=0.95 shared throughput, <=1.20 p95 ratio, <=0.75 VM-minutes."""
    return (shared_throughput >= 0.95 and p95_ratio <= 1.20
            and vm_minutes_ratio <= 0.75)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


@dataclass
class JourneyLedger:
    """Terminal outcome per offer, including zero-success workers."""
    offers: list[Offer] = field(default_factory=list)

    def record(self, offer: Offer) -> None:
        self.offers.append(offer)

    def correct_journeys(self) -> int:
        return sum(1 for o in self.offers if o.outcome == "correct")

    def cost_per_correct(self, deadline_s: float) -> float | None:
        n = self.correct_journeys()
        if n == 0:
            return None  # zero correct => no finite cost
        return sum(all_offer_latency(self.offers, deadline_s)) / n


def block_bootstrap(samples: list[float], replicates: int = 50_000,
                    block: int = 8, seed: int = 0, strata: int = 1) -> tuple[float, float]:
    """Paired whole-block bootstrap resample of >=50k replicates.

    Returns (lower, upper) where lower is the bootstrap statistic at the
    one-sided tail 0.05/(3*strata) and upper is the distribution maximum. The
    paired campaign scheduler and per-stratum bounds are PC-7 depth (staged).
    """
    if not samples:
        raise ValueError("empty sample")
    rng = random.Random(seed)
    n = len(samples)
    lows: list[float] = []
    for _ in range(replicates):
        resample: list[float] = []
        while len(resample) < n:
            start = rng.randrange(n)
            for k in range(block):
                resample.append(samples[(start + k) % n])
        resample = resample[:n]
        lows.append(nearest_rank_p95(resample))
    lows.sort()
    tail = 0.05 / (3 * max(1, strata))
    lo_idx = max(0, int(math.floor(tail * len(lows))))
    return lows[lo_idx], lows[-1]
