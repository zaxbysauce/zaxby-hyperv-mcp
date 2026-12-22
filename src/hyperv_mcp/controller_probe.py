"""Controller reporting probe as a pytest-checkable unit (issue #160, 4C / AC-10).

Wraps the b03 controller-reporting diagnostic (scripts/ci/windows-container/
b03_probe.py) into an import-safe callable with injectable seams so the corrected
controller reporting and its failure behavior can be asserted in a unit test,
while the CI workflow keeps its non-fatal entry point.
"""
from __future__ import annotations

import socket
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

__all__ = ["ProbeResult", "run_controller_probe"]


@dataclass
class ProbeResult:
    ok: bool
    port_listening: bool
    log_exists: bool
    detail: str


def run_controller_probe(
    cfg: Any = None,
    ensure_controller: Callable[[Any], None] | None = None,
    connect: Callable[[str, int, float], Any] | None = None,
    port: int = 49777,
) -> ProbeResult:
    """Drive the controller autostart path and report its observable state.

    ``ensure_controller`` and ``connect`` are injectable seams; by default they
    bind to stdio_proxy.ensure_controller and a real socket connect. Returns a
    ProbeResult; ok is True only when the controller started and the port listens.
    """
    from hyperv_mcp import stdio_proxy  # noqa: PLC0415

    if ensure_controller is None:
        ensure_controller = stdio_proxy.ensure_controller
    if connect is None:
        def connect(host: str, p: int, timeout: float) -> Any:  # noqa: ANN401
            return socket.create_connection((host, p), timeout=timeout)

    detail = ""
    try:
        ensure_controller(cfg)
    except Exception as exc:  # noqa: BLE001 - diagnostic seam
        detail = f"{type(exc).__name__}: {exc}"

    listening = False
    try:
        with connect("127.0.0.1", port, 2.0):
            listening = True
    except OSError as exc:
        detail = detail or f"connect: {exc}"

    import os  # noqa: PLC0415
    log_path = os.path.join(
        os.environ.get("LOCALAPPDATA", ""), "hyperv-mcp", f"http-controller-{port}.log")
    log_exists = os.path.exists(log_path)
    return ProbeResult(ok=listening, port_listening=listening,
                       log_exists=log_exists, detail=detail)
