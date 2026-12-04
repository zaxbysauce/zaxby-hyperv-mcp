"""The network-fault tools' detached and idempotent paths (plan critic PC-12).

The plan critic left PC-12 CARRY: "Detachable registration is unnamed: the plan labels
apply/clear detachable but never names `operations.DETACHABLE_TOOLS`. Discharge at
Phase 4.5 with real detached-call and idempotency tests."

This change adds `hyperv_network_fault_apply` and `hyperv_network_fault_clear` to
`operations.DETACHABLE_TOOLS`, so BOTH tools' paths are exercised here against the
network-fault tools themselves:

  * a DETACHED call returns an operation handle instead of the profile, and the
    body runs in the detached runner rather than before the handle is returned;
  * an IDEMPOTENCY KEY replays the stored result instead of running the body a
    second time.

BOTH tools are covered on BOTH paths.  The final critic's FC-4 caught that an
earlier revision of this file pinned only `hyperv_network_fault_apply`, which left
`hyperv_network_fault_clear` in `DETACHABLE_TOOLS` covered by nothing but the
membership-count pin: removing `hyperv_network_fault_clear` from the set left every
detached test in this file green.  A registration is only pinned when a BEHAVIOURAL
test fails when the registration is removed, so the clear tool now has its own two.

The service is replaced by a fake whose body is gated, so the assertions are about
the CONTROL PLANE (the handle, the runner, the replay) and not about a host.
"""
from __future__ import annotations

import asyncio
import importlib
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from hyperv_mcp import networkfault
from hyperv_mcp import server as server_module

CONFIG_DOC = {
    "allowed_vm_patterns": ["test-*"],
    "unrestricted": True,
    "destructive": {"network_fault": True, "require_confirm": True},
}


@pytest.fixture()
def fresh_server():
    """A server module reloaded and bootstrapped with the given environment."""

    def make(environ: dict) -> type(server_module):
        mod = importlib.reload(server_module)
        mod.bootstrap(environ or {})
        return mod

    yield make
    importlib.reload(server_module)


def _boot(tmp_path: Path, fresh_server) -> Any:
    """Boot the server with the destructive network-fault category enabled."""
    path = tmp_path / "nf-detached-config.json"
    path.write_text(json.dumps(CONFIG_DOC), encoding="utf-8")
    return fresh_server({"HYPERV_MCP_CONFIG": str(path)})


def _payload(result, label: str) -> dict:
    from conftest import content_blocks

    texts = [block for block in content_blocks(result) if getattr(block, "type", "") == "text"]
    assert texts, f"expected a JSON text payload for {label}"
    payload = json.loads(texts[0].text)
    assert isinstance(payload, dict), f"{label}: payload is not an object: {payload!r}"
    return payload


def _call(mcp, tool: str, args: dict) -> dict:
    return _payload(asyncio.run(mcp.call_tool(tool, args)), tool)


class _FakeService:
    """A network-fault service whose apply and clear bodies are gated and counted."""

    def __init__(self) -> None:
        self.calls: list[Any] = []
        self.clear_calls: list[Any] = []
        self._lock = threading.Lock()
        self.gate = threading.Event()

    def apply(self, request):
        # The body waits on the gate BEFORE it records the call, so a caller can
        # observe that the body has not run yet.
        self.gate.wait(timeout=30.0)
        with self._lock:
            self.calls.append(request)
        return networkfault.NetworkFaultProfile(
            profile_id="profile-1",
            backend_id=request.backend_id,
            vm_key=request.vm_key,
            path_key="native_hyperv_bandwidth:vm:test-vm:nic-a",
            owner=request.owner,
            generation=1,
            ttl_s=60,
            expires_at=0.0,
            baseline={},
            desired=dict(request.desired),
            effective={"state": networkfault.STATE_APPLIED},
            state=networkfault.STATE_APPLIED,
        )

    def clear(self, *, backend_id, path_key, owner, generation, confirm):
        # Gated and counted the same way apply is, so a clear call can be
        # observed not to have run before a detached handle is returned.
        self.gate.wait(timeout=30.0)
        with self._lock:
            self.clear_calls.append(
                {"backend_id": backend_id, "path_key": path_key,
                 "owner": owner, "generation": generation, "confirm": confirm})
        return networkfault.NetworkFaultProfile(
            profile_id="profile-1",
            backend_id=backend_id,
            vm_key="test-vm",
            path_key=path_key,
            owner=owner,
            generation=generation,
            ttl_s=60,
            expires_at=0.0,
            baseline={},
            desired={},
            effective={"state": networkfault.STATE_CLEARED},
            state=networkfault.STATE_CLEARED,
        )

    def status(self, **_kwargs):
        return []


def _apply_args(**overrides: Any) -> dict:
    args = {
        "backend_id": "native_hyperv_bandwidth",
        "desired": {"adapter_id": "nic-a", "bits_per_s": 100000},
        "confirm": True,
    }
    args.update(overrides)
    return args


def test_network_fault_apply_detached_returns_a_handle_and_runs_in_the_runner(
        tmp_path: Path, fresh_server, monkeypatch: pytest.MonkeyPatch) -> None:
    """A detached apply returns the operation handle, and the body runs in the
    detached runner - not before the handle is returned."""
    mod = _boot(tmp_path, fresh_server)
    fake = _FakeService()
    monkeypatch.setattr(mod, "_NETWORK_FAULT_SERVICE", fake)
    mcp = mod.get_mcp()

    handle = _call(mcp, "hyperv_network_fault_apply", _apply_args(detach=True))

    assert handle.get("op_id"), (
        f"a detached apply must return an operation handle with an op_id; "
        f"got {json.dumps(handle)[:300]}"
    )
    assert handle.get("status") == "working", (
        f"the handle must report status 'working'; got {handle.get('status')!r}"
    )
    assert fake.calls == [], (
        "the tool body must not run before the detached handle is returned; "
        f"it ran {len(fake.calls)} time(s)"
    )

    fake.gate.set()
    deadline = time.monotonic() + 10.0
    status: dict = {}
    while time.monotonic() < deadline:
        status = _call(mcp, "hyperv_op_status", {"op_id": handle["op_id"]})
        if status.get("status") in ("completed", "failed", "cancelled"):
            break
        time.sleep(0.02)
    assert status.get("status") == "completed", (
        f"the detached apply must reach completed; last status "
        f"{json.dumps(status)[:300]}"
    )
    assert len(fake.calls) == 1, (
        f"the detached runner must apply the fault exactly once; it ran {len(fake.calls)}"
    )
    result = _call(mcp, "hyperv_op_result", {"op_id": handle["op_id"]})
    assert "profile-1" in json.dumps(result), (
        f"the stored result must carry the applied profile; got {json.dumps(result)[:300]}"
    )


def test_network_fault_apply_idempotency_key_replays_without_a_second_apply(
        tmp_path: Path, fresh_server, monkeypatch: pytest.MonkeyPatch) -> None:
    """The same idempotency key applies the fault once and replays the result."""
    mod = _boot(tmp_path, fresh_server)
    fake = _FakeService()
    fake.gate.set()
    monkeypatch.setattr(mod, "_NETWORK_FAULT_SERVICE", fake)
    mcp = mod.get_mcp()

    first = _call(mcp, "hyperv_network_fault_apply",
                  _apply_args(idempotency_key="nf-apply-1"))
    second = _call(mcp, "hyperv_network_fault_apply",
                   _apply_args(idempotency_key="nf-apply-1"))

    assert len(fake.calls) == 1, (
        f"the same idempotency key must apply the fault exactly once; it ran {len(fake.calls)}"
    )
    assert second.get("replayed") is True, (
        f"the second call must be marked replayed; got {json.dumps(second)[:300]}"
    )
    assert second.get("profile_id") == first.get("profile_id"), (
        "the replayed response must carry the stored profile; "
        f"first {json.dumps(first)[:200]} second {json.dumps(second)[:200]}"
    )


def _clear_args(**overrides: Any) -> dict:
    args = {
        "backend_id": "native_hyperv_bandwidth",
        "path_key": "native_hyperv_bandwidth:vm:test-vm:nic-a",
        "generation": 1,
        "confirm": True,
    }
    args.update(overrides)
    return args


def test_network_fault_clear_detached_returns_a_handle_and_runs_in_the_runner(
        tmp_path: Path, fresh_server, monkeypatch: pytest.MonkeyPatch) -> None:
    """A detached CLEAR returns the operation handle, and the body runs in the
    detached runner - not before the handle is returned.

    The final critic's FC-4: without this pin, removing
    `hyperv_network_fault_clear` from `operations.DETACHABLE_TOOLS` left every
    detached test in this file green, so the clear tool's registration was
    covered by nothing but the membership count.
    """
    mod = _boot(tmp_path, fresh_server)
    fake = _FakeService()
    monkeypatch.setattr(mod, "_NETWORK_FAULT_SERVICE", fake)
    mcp = mod.get_mcp()

    handle = _call(mcp, "hyperv_network_fault_clear", _clear_args(detach=True))

    assert handle.get("op_id"), (
        f"a detached clear must return an operation handle with an op_id; "
        f"got {json.dumps(handle)[:300]}"
    )
    assert handle.get("status") == "working", (
        f"the handle must report status 'working'; got {handle.get('status')!r}"
    )
    assert fake.clear_calls == [], (
        "the clear body must not run before the detached handle is returned; "
        f"it ran {len(fake.clear_calls)} time(s)"
    )

    fake.gate.set()
    deadline = time.monotonic() + 10.0
    status: dict = {}
    while time.monotonic() < deadline:
        status = _call(mcp, "hyperv_op_status", {"op_id": handle["op_id"]})
        if status.get("status") in ("completed", "failed", "cancelled"):
            break
        time.sleep(0.02)
    assert status.get("status") == "completed", (
        f"the detached clear must reach completed; last status "
        f"{json.dumps(status)[:300]}"
    )
    assert len(fake.clear_calls) == 1, (
        f"the detached runner must clear the profile exactly once; it ran "
        f"{len(fake.clear_calls)}"
    )
    assert fake.clear_calls[0]["path_key"] == (
        "native_hyperv_bandwidth:vm:test-vm:nic-a"), (
        "the detached body must clear the path the caller named; got "
        f"{json.dumps(fake.clear_calls[0])[:300]}"
    )


def test_network_fault_clear_idempotency_key_replays_without_a_second_clear(
        tmp_path: Path, fresh_server, monkeypatch: pytest.MonkeyPatch) -> None:
    """The same idempotency key clears the profile once and replays the result."""
    mod = _boot(tmp_path, fresh_server)
    fake = _FakeService()
    fake.gate.set()
    monkeypatch.setattr(mod, "_NETWORK_FAULT_SERVICE", fake)
    mcp = mod.get_mcp()

    first = _call(mcp, "hyperv_network_fault_clear",
                  _clear_args(idempotency_key="nf-clear-1"))
    second = _call(mcp, "hyperv_network_fault_clear",
                   _clear_args(idempotency_key="nf-clear-1"))

    assert len(fake.clear_calls) == 1, (
        f"the same idempotency key must clear the profile exactly once; it ran "
        f"{len(fake.clear_calls)}"
    )
    assert second.get("replayed") is True, (
        f"the second call must be marked replayed; got {json.dumps(second)[:300]}"
    )
    # The STORED RESULT, not just the marker: a replay that returned an empty or
    # wrong payload with the `replayed` flag set would satisfy the two
    # assertions above, so the replayed response must carry the same profile
    # the first call produced.
    #
    # The FIRST response's identity fields are asserted PRESENT before they are
    # compared.  Comparing two possibly-absent fields proves nothing: `None ==
    # None` passes, so a replay carrying only `replayed: true` and a cleared
    # state would satisfy the comparison if the first response omitted them
    # too.  Asserting the first response carries the expected profile id and
    # path makes the comparison meaningful.
    assert first.get("profile_id") == "profile-1", (
        f"the first call must return the applied profile; got {json.dumps(first)[:300]}"
    )
    assert first.get("path_key") == "native_hyperv_bandwidth:vm:test-vm:nic-a", (
        f"the first call must return the named path; got {json.dumps(first)[:300]}"
    )
    assert second.get("profile_id") == first.get("profile_id"), (
        "the replayed response must carry the stored profile; "
        f"first {json.dumps(first)[:200]} second {json.dumps(second)[:200]}"
    )
    assert second.get("path_key") == first.get("path_key"), (
        "the replayed response must carry the stored path; "
        f"first {json.dumps(first)[:200]} second {json.dumps(second)[:200]}"
    )
    assert second.get("state") == networkfault.STATE_CLEARED, (
        "the replayed response must carry the cleared state; "
        f"got {second.get('state')!r}"
    )
