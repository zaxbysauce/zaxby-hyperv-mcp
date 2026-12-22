"""Dedicated Windows VM allocation layer (issue #160, 4A).

A dedicated allocation is a quota'd, owner-bound, generation-stamped reservation
of a Windows VM slot for one authenticated client. It is NOT a lease: a lease is
per-VM mutual exclusion between callers; an allocation is a warm slot handed to
one owner, admitted through a per-allocation generation barrier so that neither a
regrant nor a machine reset can pass an in-flight effect.

Admission is a SINGLE serialized operation (``admit``/``barrier``) performed under
one lock: it validates state/generation/expiry AND registers the in-flight effect
atomically, so drain, regrant, queued cancellation, accepted-effect waiting,
unknown-effect quarantine and machine reset all observe the same committed record.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "AllocatorError", "StaleGeneration", "AdmissionClosed",
    "Allocation", "Barrier", "AllocatorStore",
]


class AllocatorError(Exception):
    """Base class for allocator failures."""


class StaleGeneration(AllocatorError):
    """A barrier/effect was bound to a generation the row has since moved past."""


class AdmissionClosed(AllocatorError):
    """Admission is closed for this allocation (revoked or quarantined)."""


@dataclass
class Allocation:
    alloc_id: str
    owner: str
    vm_key: str
    generation: int
    state: str
    quota: int
    in_flight: list[str] = field(default_factory=list)
    expires_at: float = 0.0


_SCHEMA = """
CREATE TABLE IF NOT EXISTS vm_allocations (
    alloc_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    vm_key TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    state TEXT NOT NULL,
    quota INTEGER NOT NULL,
    in_flight_json TEXT NOT NULL DEFAULT '[]',
    fixtures_json TEXT NOT NULL DEFAULT '[]',
    processes_json TEXT NOT NULL DEFAULT '[]',
    expires_at REAL NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
)
"""

_COLS = (
    "alloc_id", "owner", "vm_key", "generation", "state", "quota",
    "in_flight", "fixtures", "processes", "expires_at",
)


class Barrier:
    """A generation-bound admission handle.

    ``register_in_flight`` records the effect under the store lock so a concurrent
    drain/regrant cannot interleave. ``pause`` parks the writer across an expiry;
    ``resume_or_refuse`` reports whether the writer finished before handoff
    ("finished") or never took effect ("never_effective").
    """

    def __init__(self, store: AllocatorStore, alloc_id: str, generation: int) -> None:
        self._store = store
        self.alloc_id = alloc_id
        self.generation = generation
        self._paused = False
        self._effects: list[str] = []

    def register_in_flight(self, effect_id: str) -> None:
        self._effects.append(effect_id)
        self._store._register_in_flight(self.alloc_id, self.generation, effect_id)

    def pause(self) -> None:
        self._paused = True

    def resume_or_refuse(self) -> str:
        row = self._store.get(self.alloc_id)
        if row is None or row["generation"] != self.generation:
            return "never_effective"
        return "finished"


class AllocatorStore:
    """SQLite-backed dedicated-allocation store with a serialized admission lock."""

    def __init__(self, path: str, clock: Any = None) -> None:
        self._path = str(path)
        self._clock = clock or time.time
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        # Concurrent opens of a fresh DB can collide on the WAL switch and the
        # schema DDL. A busy timeout plus a bounded retry keeps setup from
        # crashing with a raw sqlite3.OperationalError (FC-10).
        self._conn.execute("PRAGMA busy_timeout=5000")
        for _ in range(100):
            try:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute(_SCHEMA)
                self._conn.commit()
                break
            except sqlite3.OperationalError:
                time.sleep(0.05)
        else:
            raise AllocatorError(
                f"could not initialise allocator store at {self._path}")

    # -- internals ---------------------------------------------------------
    def _row(self, alloc_id: str) -> dict[str, Any] | None:
        cur = self._conn.execute(
            "SELECT alloc_id,owner,vm_key,generation,state,quota,"
            "in_flight_json,fixtures_json,processes_json,expires_at "
            "FROM vm_allocations WHERE alloc_id=?", (alloc_id,))
        r = cur.fetchone()
        if r is None:
            return None
        row = dict(zip(_COLS, r, strict=True))
        row["in_flight"] = json.loads(row["in_flight"])
        row["fixtures"] = json.loads(row["fixtures"])
        row["processes"] = json.loads(row["processes"])
        return row

    def _write_json(self, alloc_id: str, col: str, value: list[str]) -> None:
        self._conn.execute(
            f"UPDATE vm_allocations SET {col}=?, updated_at=? WHERE alloc_id=?",
            (json.dumps(value), self._clock(), alloc_id))
        self._conn.commit()

    def _register_in_flight(self, alloc_id: str, generation: int, effect_id: str) -> None:
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            if row["generation"] != generation:
                raise StaleGeneration(f"generation moved for {alloc_id}")
            if row["state"] in ("revoked", "quarantined"):
                raise AdmissionClosed(f"admission closed for {alloc_id}")
            inflight = row["in_flight"]
            inflight.append(effect_id)
            self._write_json(alloc_id, "in_flight_json", inflight)

    # -- public lifecycle --------------------------------------------------
    def get(self, alloc_id: str) -> dict[str, Any] | None:
        return self._row(alloc_id)

    def acquire(self, vm_key: str, owner: str, quota: int, ttl_s: float) -> Allocation:
        with self._lock:
            quota = max(1, int(quota))
            ttl_s = max(1.0, float(ttl_s))
            # Exclusivity: a vm_key is dedicated to one owner while an active OR
            # quarantined allocation exists for it. A lapsed active row with no
            # in-flight effects is expired in place and stops blocking.
            now = self._clock()
            # BEGIN IMMEDIATE takes the write lock up front so the exclusivity
            # check and the insert are one atomic transaction across processes
            # (the RLock only serializes threads within one process).
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "SELECT alloc_id, owner, state, in_flight_json, expires_at "
                    "FROM vm_allocations WHERE vm_key=? AND state IN ('active','quarantined')",
                    (vm_key,))
                for rid, rowner, rstate, ifjson, exp in cur.fetchall():
                    if rowner == owner:
                        continue
                    if rstate == "active" and exp and exp < now:
                        inflight = json.loads(ifjson) if ifjson else []
                        if not inflight:
                            self._conn.execute(
                                "UPDATE vm_allocations SET state='expired', updated_at=? "
                                "WHERE alloc_id=?", (now, rid))
                            continue
                    raise AllocatorError(
                        f"vm_key {vm_key!r} is already dedicated to {rowner!r}")
                alloc_id = uuid.uuid4().hex
                self._conn.execute(
                    "INSERT INTO vm_allocations (alloc_id,owner,vm_key,generation,state,"
                    "quota,in_flight_json,fixtures_json,processes_json,expires_at,"
                    "created_at,updated_at) VALUES (?,?,?,1,'active',?,'[]','[]','[]',?,?,?)",
                    (alloc_id, owner, vm_key, quota, now + ttl_s, now, now))
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            return Allocation(alloc_id, owner, vm_key, 1, "active", quota, [], now + ttl_s)

    def renew(self, alloc_id: str, owner: str, ttl_s: float = 300.0) -> None:
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            if row["owner"] != owner:
                raise AllocatorError("foreign owner")
            if row["state"] in ("released", "quarantined"):
                raise AllocatorError(
                    f"cannot renew a {row['state']} allocation {alloc_id}")
            self._conn.execute(
                "UPDATE vm_allocations SET expires_at=?, updated_at=? WHERE alloc_id=?",
                (self._clock() + ttl_s, self._clock(), alloc_id))
            self._conn.commit()

    def reattach(self, alloc_id: str, owner: str) -> Allocation:
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            if row["owner"] != owner:
                raise AllocatorError("foreign owner")
            return Allocation(row["alloc_id"], row["owner"], row["vm_key"],
                              row["generation"], row["state"], row["quota"],
                              row["in_flight"], row["expires_at"])

    def release(self, alloc_id: str, owner: str) -> None:
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            if row["owner"] != owner:
                raise AllocatorError("foreign owner")
            self._conn.execute(
                "UPDATE vm_allocations SET state='released', updated_at=? WHERE alloc_id=?",
                (self._clock(), alloc_id))
            self._conn.commit()

    def quarantine(self, alloc_id: str, owner: str, reason: str = "") -> None:
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            if row["owner"] != owner:
                raise AllocatorError("foreign owner")
            self._conn.execute(
                "UPDATE vm_allocations SET state='quarantined', updated_at=? WHERE alloc_id=?",
                (self._clock(), alloc_id))
            self._conn.commit()

    def expire(self, alloc_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE vm_allocations SET state='expired', updated_at=? WHERE alloc_id=?",
                (self._clock(), alloc_id))
            self._conn.commit()

    def regrant(self, alloc_id: str) -> int:
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            if row["state"] == "quarantined":
                raise AllocatorError(
                    f"cannot regrant quarantined allocation {alloc_id}")
            new_gen = row["generation"] + 1
            self._conn.execute(
                "UPDATE vm_allocations SET generation=?, state='active', updated_at=? "
                "WHERE alloc_id=?", (new_gen, self._clock(), alloc_id))
            self._conn.commit()
            return new_gen

    def revoke(self, alloc_id: str) -> None:
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            state = "quarantined" if row["in_flight"] else "revoked"
            self._conn.execute(
                "UPDATE vm_allocations SET state=?, updated_at=? WHERE alloc_id=?",
                (state, self._clock(), alloc_id))
            self._conn.commit()

    # -- admission barrier -------------------------------------------------
    def admit(self, alloc_id: str, generation: int,
              effect_id: str | None = None) -> None:
        """ONE serialized admission operation.

        Under a single lock hold it validates state/generation/expiry AND, when
        an effect_id is given, registers the in-flight effect, so no
        drain/regrant/queued-cancel can interleave between validation and
        registration. Raises StaleGeneration when the generation moved,
        AdmissionClosed when admission is closed or expired.
        """
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            if row["generation"] != generation:
                raise StaleGeneration(f"generation moved for {alloc_id}")
            if row["state"] != "active":
                raise AdmissionClosed(
                    f"admission closed for {alloc_id} (state={row['state']})")
            if row["expires_at"] and row["expires_at"] < self._clock():
                raise AdmissionClosed(f"allocation {alloc_id} expired")
            if effect_id is not None:
                inflight = row["in_flight"]
                inflight.append(effect_id)
                self._write_json(alloc_id, "in_flight_json", inflight)

    @contextmanager
    def barrier(self, alloc_id: str, generation: int) -> Iterator[Barrier]:
        # Hold the admission lock across validation AND the yielded body: the
        # lock is reentrant, so register_in_flight inside the body runs under the
        # same hold, and a concurrent regrant/drain blocks until the barrier ends.
        with self._lock:
            self.admit(alloc_id, generation)
            yield Barrier(self, alloc_id, generation)

    # -- publication generation check --------------------------------------
    def publish_artifact_ok(self, alloc_id: str, generation: int) -> bool:
        row = self._row(alloc_id)
        if row is None:
            return False
        return row["generation"] == generation and row["state"] == "active"

    # -- handback ----------------------------------------------------------
    def mark_fixture(self, alloc_id: str, name: str) -> None:
        self._add(alloc_id, "fixtures_json", name)

    def clear_fixture(self, alloc_id: str, name: str) -> None:
        self._remove(alloc_id, "fixtures_json", name)

    def mark_owned_process(self, alloc_id: str, name: str) -> None:
        self._add(alloc_id, "processes_json", name)

    def stop_owned_process(self, alloc_id: str, name: str) -> None:
        self._remove(alloc_id, "processes_json", name)

    def _add(self, alloc_id: str, col: str, name: str) -> None:
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            key = "fixtures" if col == "fixtures_json" else "processes"
            lst = row[key]
            if name not in lst:
                lst.append(name)
            self._write_json(alloc_id, col, lst)

    def _remove(self, alloc_id: str, col: str, name: str) -> None:
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            key = "fixtures" if col == "fixtures_json" else "processes"
            lst = [x for x in row[key] if x != name]
            self._write_json(alloc_id, col, lst)

    def handback(self, alloc_id: str) -> bool:
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                return False
            if row["fixtures"] or row["processes"] or row["in_flight"]:
                return False
            self._conn.execute(
                "UPDATE vm_allocations SET state='released', updated_at=? WHERE alloc_id=?",
                (self._clock(), alloc_id))
            self._conn.commit()
            return True

    def complete_in_flight(self, alloc_id: str, generation: int,
                           effect_id: str) -> None:
        """Remove a completed in-flight effect under the admission lock."""
        with self._lock:
            row = self._row(alloc_id)
            if row is None:
                raise AllocatorError(f"unknown allocation {alloc_id}")
            if row["generation"] != generation:
                raise StaleGeneration(f"generation moved for {alloc_id}")
            inflight = [x for x in row["in_flight"] if x != effect_id]
            self._write_json(alloc_id, "in_flight_json", inflight)


_STORES: dict[str, AllocatorStore] = {}
_STORES_LOCK = threading.Lock()


def get_store(path: str, clock: Any = None) -> AllocatorStore:
    """Process-singleton store per path, so admission is serialized across calls
    and threads that share a state-db path (FC-3)."""
    key = str(path)
    store = _STORES.get(key)
    if store is None:
        with _STORES_LOCK:
            store = _STORES.get(key)
            if store is None:
                store = AllocatorStore(path, clock)
                _STORES[key] = store
    return store
