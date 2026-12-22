"""Issue #159 root identity and VM admission checks.

RED at base, GREEN after the fix. The identity provider is mocked so these
checks exercise admission behavior without Hyper-V or a Windows-only API.
"""

from __future__ import annotations

import json
import re

import pytest

from hyperv_mcp import evidencejournal as ej
from hyperv_mcp import evidenceverify, vmident
from hyperv_mcp.config import Config


@pytest.fixture(autouse=True)
def _restore_seams_and_registry():
    ej.reset_for_tests()
    saved = (ej._get_config, ej._is_mutating, ej._screenshot)
    yield
    ej._get_config, ej._is_mutating, ej._screenshot = saved
    ej.reset_for_tests()


def _install(cfg: Config) -> None:
    ej.install(
        get_config=lambda: cfg,
        is_mutating=lambda name: False,
        screenshot=lambda *args, **kwargs: {},
    )


def _cfg(tmp_path) -> Config:
    return Config(unrestricted=True, host_write_roots=[str(tmp_path)])


def _identity_values(root) -> list[tuple[str, str]]:
    """Return normalized JSON key/scalar pairs for identity assertions."""
    values: list[tuple[str, str]] = []

    def walk(value, key=""):
        if isinstance(value, dict):
            for child_key, child in value.items():
                walk(child, child_key)
        elif isinstance(value, list):
            for child in value:
                walk(child, key)
        elif isinstance(value, (str, int)):
            normalized = re.sub(r"[^a-z0-9]", "", key.lower())
            values.append((normalized, str(value)))

    for path in root.rglob("*.json"):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        walk(document)
    return values


def _assert_identity_record(cfg: Config, volume: str, file_id: str) -> None:
    values = _identity_values(evidenceverify.verifier_root(cfg))
    volume_keys = {"volume", "volumeserialnumber", "volumidentity"}
    file_keys = {"fileid", "fileindex", "directoryfileid"}
    assert any(key in volume_keys and value == volume for key, value in values), values
    assert any(key in file_keys and value == file_id for key, value in values), values


def test_root_claim_stores_filesystem_identity_binding(tmp_path, monkeypatch):
    """AC1: the durable claim contains the provider's volume and file ID."""
    monkeypatch.setattr(
        evidenceverify, "root_identity", lambda path: ("vol-1", "file-1"), raising=False
    )
    cfg = _cfg(tmp_path)
    _install(cfg)

    result = ej.start_run(str(tmp_path / "identity-run"), [], agent="tester")

    assert result.get("ok") is True, result
    _assert_identity_record(cfg, "vol-1", "file-1")


def test_changed_root_identity_refuses_start_and_stop(tmp_path, monkeypatch):
    """AC2: a changed object identity refuses later start and stop operations."""
    identity = ["vol-1", "file-1"]
    monkeypatch.setattr(
        evidenceverify, "root_identity", lambda path: tuple(identity), raising=False
    )
    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "changed-identity-run"
    first = ej.start_run(str(root), [], agent="tester")
    assert first.get("ok") is True, first

    identity[1] = "file-2"
    again = ej.start_run(str(root), [], agent="tester")
    assert again.get("ok") is not True, again
    assert "identity" in again.get("error", "").lower(), again

    stopped = ej.stop_run(first["run_id"])
    assert stopped.get("ok") is not True, stopped
    assert "identity" in stopped.get("error", "").lower(), stopped


def test_start_resolves_vm_identities_through_vmident(tmp_path, monkeypatch):
    """AC3: a cold name is canonicalized before coverage is decided."""
    from hyperv_mcp import console

    monkeypatch.setattr(console, "_NAME_GUID_HINTS", {})
    calls = []

    def resolve(cfg, vm_name="", vm_id=""):
        calls.append((vm_name, vm_id))
        return vmident.VMRef(id="guid-1", name="vm-name")

    monkeypatch.setattr(vmident, "resolve", resolve)
    cfg = _cfg(tmp_path)
    _install(cfg)

    result = ej.start_run(str(tmp_path / "vm-identity-run"), ["vm-name"], agent="tester")

    assert result.get("ok") is True, result
    assert calls, "start_run did not call vmident.resolve"
    assert ej.has_open_run("tester", {"guid-1"}) is True


@pytest.mark.parametrize(
    "message", ["unresolved VM", "vm_name and vm_id refer to different VMs"]
)
def test_start_refuses_vm_identity_conflict_before_artifacts(
    tmp_path, monkeypatch, message
):
    """AC4: resolution failure or conflict refuses before root creation."""

    def resolve(cfg, vm_name="", vm_id=""):
        raise ValueError(message)

    monkeypatch.setattr(vmident, "resolve", resolve)
    cfg = _cfg(tmp_path)
    _install(cfg)
    root = tmp_path / "vm-conflict-run"

    result = ej.start_run(str(root), ["vm-name"], agent="tester")

    assert result.get("ok") is not True, result
    assert result.get("error_class") == "invalid", result
    assert message in result.get("error", ""), result
    assert not root.exists(), "a refused start created the run root"
