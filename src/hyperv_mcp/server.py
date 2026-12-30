"""
hyperv_mcp.server -- MCP server for Hyper-V VM management (hardened fork).

Exposes 101 tools: VM lifecycle, checkpoints, kernel debug setup (KDNET/KDCOM),
guest execution and file transfer via PowerShell Direct, guest access
diagnostics/repair and managed guest jobs, reboot recovery verification,
host-to-guest HTTP relay, console observation and input (WMI), evidence
capture, element-level UI Automation through the in-session guest helper,
VM/media/video provisioning, orchestration waits, and server runtime
provenance. Security model:

  - Credentials resolve from env vars / credential files; username/password
    tool parameters exist only when config allow_inline_credentials=true.
    Passwords never appear on process command lines (EncodedCommand + stdin).
  - Policy: VM-name patterns and host/guest read/write roots, deny-by-default.
    Every axis is DENIED until configured; explicit unrestricted mode exists
    for disposable labs (HYPERV_MCP_UNRESTRICTED=1 or config unrestricted=true).
  - Destructive operations (stop/reset/restore/remove/KD/elevated/guest-write)
    are gated per category plus a confirm parameter.
  - Structured audit log per operation (secret-safe).

Configuration: HYPERV_MCP_CONFIG (JSON file) — see README for the schema and
worked examples. Run `hyperv-mcp --check-env` to print the effective policy
and runtime provenance (PowerShell probe, config digest, git revision).
"""

import argparse
import base64
import dataclasses
import importlib.metadata
import json
import os
import re
import subprocess
import sys
import threading
from collections.abc import Callable
from contextlib import asynccontextmanager
from typing import Any, cast

import anyio
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import Image, MCPServer
from mcp.shared.exceptions import UrlElicitationRequiredError
from mcp.types import LATEST_PROTOCOL_VERSION, CallToolResult, TextContent
from pydantic import AnyHttpUrl

from . import __version__ as _pkg_version
from . import (
    admission,
    auditlog,
    cdp,
    console,
    credentials,
    diagnostics,
    errors,
    evidence,
    evidencejournal,
    filetransfer,
    guestexec,
    guestjobs,
    harvest,
    leases,
    lifecycle,
    logemit,
    media,
    networkfault,
    operations,
    policy,
    psdsessions,
    pswindows,
    readiness,
    relay,
    repair,
    statestore,
    stdio_proxy,
    timing,
    toolschema,
    uia,
    vmident,
    vmlocks,
)
from .config import Config, ConfigError
from .credentials import CredentialError

__all__ = ["mcp", "main", "bootstrap", "configure_http_auth"]  # noqa: F822 (mcp: module __getattr__)

# Issue #108: one source of truth. pyproject.toml is the release-time literal;
# the package binds it as __version__, and every user-visible version string
# (CLI banner, --version, --check-env, initialize serverInfo) derives from it
# here. test_version_consistency.py pins the three sites together.
VERSION = _pkg_version
_NETWORK_FAULT_SERVICE: Any = None

#: Issue #24: the detached-op runner admission bound, sized once per
#: bootstrap (operations.runner_bound, defaulting to max_host_powershell).
#: Acquired synchronously in the guard/interceptor BEFORE an op row exists
#: and released by the runner when it finishes, so excess detached calls are
#: refused with a retryable busy envelope instead of queued without bound.
_RUNNER_SLOTS: Any = None


def _runner_slots() -> threading.BoundedSemaphore:
    """The current detached-runner admission semaphore (sized at bootstrap)."""
    global _RUNNER_SLOTS
    if _RUNNER_SLOTS is None:
        raise RuntimeError("bootstrap has not sized the runner slots yet")
    return _RUNNER_SLOTS


# Issue #24 (implementation-review R2/R13): the synchronous body gates a
# detached call must pass BEFORE any op row exists. The bodies re-check
# them anyway (they are pure functions of (cfg, confirm)); running them
# here means a denied call never yields an op_id and a mistyped argument
# (e.g. confirm: "banana", which pydantic-coercion would refuse on the sync
# path) never reaches the detached body as truthy.
_OPERATIONS_DESTRUCTIVE_GATES: dict[str, Callable[[Config, dict], None]] = {
    "hyperv_network_fault_apply": lambda cfg, a: policy.require_destructive(
        cfg, "network_fault", bool(a.get("confirm")), "apply network fault profile"),
    "hyperv_network_fault_clear": lambda cfg, a: policy.require_destructive(
        cfg, "network_fault", bool(a.get("confirm")), "clear network fault profile"),
    "hyperv_stop_vm": lambda cfg, a: policy.require_destructive(
        cfg, "stop", bool(a.get("confirm")),
        f"stop VM '{a.get('vm_name') or a.get('vm_id')}'"),
    "hyperv_reset_vm": lambda cfg, a: policy.require_destructive(
        cfg, "reset", bool(a.get("confirm")),
        f"hard reset VM '{a.get('vm_name') or a.get('vm_id')}'"),
    "hyperv_checkpoint_restore": lambda cfg, a: policy.require_destructive(
        cfg, "checkpoint_restore", bool(a.get("confirm")),
        f"restore VM '{a.get('vm_name') or a.get('vm_id')}' to '{a.get('checkpoint_name')}'"),
    "hyperv_checkpoint_remove": lambda cfg, a: policy.require_destructive(
        cfg, "checkpoint_remove", bool(a.get("confirm")),
        f"remove checkpoint '{a.get('checkpoint_name')}' from VM '{a.get('vm_name') or a.get('vm_id')}'"),
    "hyperv_vm_create": lambda cfg, a: policy.require_destructive(
        cfg, "vm_provision", bool(a.get("confirm")), f"create VM '{a.get('name')}'"),
    "hyperv_vm_remove": lambda cfg, a: policy.require_destructive(
        cfg, "vm_remove", bool(a.get("confirm")),
        f"remove VM '{a.get('vm_name') or a.get('vm_id')}'"),
    "hyperv_guest_put": lambda cfg, a: policy.require_destructive(
        cfg, "guest_write", bool(a.get("confirm")),
        f"write '{a.get('remote_path')}' on '{a.get('vm_name') or a.get('vm_id')}'"),
    "hyperv_guest_run": lambda cfg, a: (
        policy.require_destructive(
            cfg, "elevated_exec", bool(a.get("confirm")),
            f"run an elevated script on '{a.get('vm_name') or a.get('vm_id')}'")
        if a.get("elevated") else None
    ),
    "hyperv_guest_run_ps": lambda cfg, a: (
        policy.require_destructive(
            cfg, "elevated_exec", bool(a.get("confirm")),
            f"run an elevated script on '{a.get('vm_name') or a.get('vm_id')}'")
        if a.get("elevated") else None
    ),
    # Issue #46: the grounding click's coordinates are MODEL-PROPOSED, so
    # its confirm is UNCONDITIONAL - the destructive policy's require_confirm
    # switch must not be able to waive it, and the console_input category
    # still has to be enabled.
    "hyperv_console_click_target": lambda cfg, a: _require_grounding_click(
        cfg, a),
}


def _require_grounding_click(cfg: Config, arguments: dict) -> None:
    """The detached preflight gate of the grounding click (issue #46)."""
    if arguments.get("confirm") is not True:
        raise policy.PolicyDenied(
            "confirm",
            "the grounding click requires confirm=true (its coordinates are "
            "model-proposed; the confirm is never waived)")
    policy.require_category(
        cfg, "console_input",
        f"click the grounding target on "
        f"'{arguments.get('vm_name') or arguments.get('vm_id')}' console")


def _operations_preflight(name: str, arguments: dict, tool_obj: Any = None) -> None:
    """The synchronous preflight for a detached/tasks call: SDK argument
    validation (R13 - the runner invokes the raw fn, bypassing Tool.run's
    pydantic validation), the VM policy screen for every vm-bearing tool
    (including the wait_* tools that have no TOOL_SCOPES entry), and the
    destructive confirm/category gate (R2). Raises PolicyDenied /
    ValidationError / ValueError; the caller converts to its envelope."""
    cfg = CFG
    if cfg is None:
        raise RuntimeError("bootstrap has not run")
    if tool_obj is not None:
        validate = getattr(tool_obj, "fn_metadata", None)
        validate_args = getattr(validate, "validate_arguments", None)
        if validate_args is not None:
            validate_args(dict(arguments))
    vm_name = str(arguments.get("vm_name") or "")
    if vm_name:
        vmident.checked_caller_name(vm_name)
        policy.vm_allowed(cfg, vm_name)
    gate = _OPERATIONS_DESTRUCTIVE_GATES.get(name)
    if gate is not None:
        gate(cfg, arguments)


def _tool_fn_resolver(name: str) -> Callable[..., Any]:
    """The raw tool function behind a registered tool name, for a detached
    runner (the guard path passes tool.fn directly; the tasks interceptor
    resolves by name)."""
    tools = getattr(get_mcp(), "_tool_manager", None)
    registry = getattr(tools, "_tools", {}) or {}
    tool = registry.get(name)
    fn = getattr(tool, "fn", None)
    if fn is None:
        raise ValueError(f"no registered tool {name!r} to detach")
    return fn

_INSTRUCTIONS = (
    "Hyper-V VM management MCP (hardened). VM lifecycle, checkpoints, "
    "KDNET/KDCOM setup, PowerShell Direct guest execution and file "
    "transfer, guest access diagnostics and narrow repair, managed guest "
    "jobs, reboot recovery checks, a loopback host-to-guest HTTP relay, "
    "console observation/input, and evidence capture. Policy defaults are "
    "DENY-BY-DEFAULT: configure HYPERV_MCP_CONFIG (allowed VM patterns and "
    "path roots) or set HYPERV_MCP_UNRESTRICTED=1 for disposable labs. "
    "Destructive operations additionally need confirm=true. "
    "Run `hyperv-mcp --check-env` to print the effective policy and runtime "
    "provenance (PowerShell, config digest, git revision)."
)

_mcp: MCPServer | None = None
_http_token_verifier = None
_bootstrapped = False
_compat_warning_shown = False
CFG: Config | None = None


def configure_http_auth(token_verifier) -> None:
    """Install a bearer-token verifier BEFORE bootstrap().

    Only effective for streamable-http serving (stdio ignores it); must be
    called before the MCPServer instance is constructed.
    """
    global _http_token_verifier
    if _bootstrapped:
        raise RuntimeError("configure_http_auth() must be called before bootstrap()")
    _http_token_verifier = token_verifier


def __getattr__(name: str):
    """`from hyperv_mcp.server import mcp` keeps working (0xntpower serve_http
    compat): lazily bootstraps and returns the MCPServer instance.

    WARNING: this compat instance has NO bearer-token verifier installed —
    serving it over streamable-http yields an unauthenticated endpoint.
    Use the `hyperv-mcp-http` entry point for HTTP.
    """
    if name == "mcp":
        instance = get_mcp()
        if not _compat_warning_shown:
            logemit.log_line(
                "[hyperv-mcp] WARNING: compat import of `server.mcp` yields an "
                "MCPServer instance WITHOUT bearer-token auth; serving it over "
                "streamable-http exposes an unauthenticated endpoint. Prefer "
                "the `hyperv-mcp-http` entry point."
            )
            globals()["_compat_warning_shown"] = True
        return instance
    raise AttributeError(name)


def get_mcp() -> MCPServer:
    if _mcp is None:
        bootstrap()
    assert _mcp is not None
    return _mcp


def _make_tool_limiter_lifespan(cap: int):
    """Build the server lifespan that bounds tool concurrency.

    mcp 2.x runs every sync tool body on a worker thread via
    anyio.to_thread.run_sync, which draws from the DEFAULT thread limiter
    (40 tokens, scoped to the running event loop and shared with anything
    else using to_thread). Resize that default limiter to a dedicated bound
    above the host PowerShell slot pool (2 x max_host_powershell, default
    16) at server start: a tool thread queued on a PowerShell slot holds a
    limiter token, so PS-heavy saturation delays — it cannot deadlock,
    because slots are released when their child completes and no thread
    waits on another thread — and PS-free tools keep admission instead of
    inheriting anyio's global default. The sizing covers the slot queue and
    the VM-lock queue's single holder; it does not reserve a class for
    PS-free tools, so a fully lock-queued pool can still delay them
    (documented bound, issue #68): 1 lock holder + 15 lock-queued calls can
    occupy every token for up to vm_lock_wait_s (30 s default), delaying
    PS-free admission up to that bound; the fairness reserve is the
    #68-supplement admission layer, not this bound. Entered once per server
    run on both transports (stdio and streamable-http); in-process
    embedders driving `call_tool` directly never enter it and keep anyio's
    40-token default. On exit the lifespan RESTORES the captured prior
    token count (issue #68) so a co-tenant to_thread user in the same
    event loop keeps its own bound.
    """

    @asynccontextmanager
    async def _tool_limiter_lifespan(_server: MCPServer):
        limiter = anyio.to_thread.current_default_thread_limiter()
        prior_tokens = limiter.total_tokens  # captured BEFORE the resize (issue #68)
        limiter.total_tokens = 2 * cap
        # The SDK's default lifespan yields {}; replacing it with a bare
        # yield would make request_context.lifespan_context None for any
        # embedder that subscripts it.
        try:
            yield {}
        finally:
            # Issue #68: restore the captured prior token count so a
            # co-tenant to_thread user in the same event loop is not left
            # with the shrunken bound after the server exits (the CAPTURED
            # value, never a hardcoded constant).
            limiter.total_tokens = prior_tokens
            # Every pooled PowerShell Direct worker is a live host
            # powershell.exe holding a decrypted credential. Closing them here
            # is what returns the host process count to zero on server exit
            # without waiting out the idle TTL (issue #21).
            psdsessions.close_default_pool()

    return _tool_limiter_lifespan


def bootstrap(
    environ: dict[str, str] | None = None, *, config: Config | None = None
) -> Config:
    """Load config, wire modules, register tools. Idempotent.

    `config` (issue #23) lets an entry point that has already loaded and
    ADJUSTED the config -- http_entry forces leases.required on for the shared
    controller -- hand the adjusted object straight through. Without it the
    adjusted copy was dead: bootstrap re-loaded from the environment and the
    controller silently ran with required-mode off.
    """
    global CFG, _mcp, _bootstrapped, _NETWORK_FAULT_SERVICE
    if _bootstrapped:
        return CFG  # type: ignore[return-value]
    cfg = config if config is not None else Config.load(environ)
    credentials.init(cfg)
    pswindows.init(cfg, credentials.redact)
    auditlog.init(cfg)
    _NETWORK_FAULT_SERVICE = networkfault.build_service(cfg)
    vmlocks.set_default_wait_s(cfg.vm_lock_wait_s)  # issue #14 bounded lock wait
    # issue #23: wire the cross-process lease row into vm_lock, plus the
    # scope/agent resolvers the row needs. http_entry turns leases.required
    # on for the shared controller; standalone stdio stays opt-in.
    vmlocks.set_store_provider(lambda: CFG)
    vmlocks.set_scope_resolver(
        lambda: _tool_scope(vmlocks.current_tool() or "") or "call"
    )
    vmlocks.set_agent_resolver(auditlog.current_agent_id)
    # issue #21: install the reusable PS Direct session pool. A no-op when the
    # flag is off, and the session cap is derived from the host PowerShell cap
    # so pooled workers cannot starve the per-call legs of slots.
    psdsessions.install_default_pool(cfg)
    # issue #131: wire the evidence-journal seams (late injection breaks
    # the import cycle; mutating = lease-scoped, the authoritative map).
    evidencejournal.reset_for_tests()
    evidencejournal.install(
        get_config=_cfg,
        # Issue #46: the optional grounding click is mutating too - it
        # dispatches console input - so the journal must record it like any
        # other console tool. The optional scope table is consulted for the
        # same reason the lease gate consults it.
        is_mutating=lambda name: _tool_scope(name) is not None,
        screenshot=_journal_screenshot,
    )
    auth = None
    if _http_token_verifier is not None:
        # MCPServer requires AuthSettings when a token_verifier is installed.
        auth = AuthSettings(
            issuer_url=AnyHttpUrl("http://127.0.0.1"),  # static-token issuer (local)
            resource_server_url=AnyHttpUrl("http://127.0.0.1"),
            validate_token_resource=False,
        )
    # Issue #24: the runner admission bound and the SEP-2663 tasks bridge.
    # The semaphore is (re)sized at every bootstrap so a module reload in
    # tests rebuilds it; operations.guard_consult acquires it synchronously
    # before an op row exists.
    global _RUNNER_SLOTS
    _RUNNER_SLOTS = threading.BoundedSemaphore(
        max(1, int(cfg.operations.runner_bound or cfg.max_host_powershell))
    )
    # Issue #68 supplement (workstream C): size the classed-admission budget
    # with the same arithmetic the tool-limiter lifespan uses (2 x
    # max_host_powershell), so the reserved light lane sits ahead of the
    # thread bound. light_reserve=None is the OMITTED default (resolved to
    # min(2, total - 1), bootstrap-valid at every cap including 1); a
    # supplied invalid value raises here — startup fails loudly, never
    # clamped. The ValueError is translated to ConfigError (PR #123 review
    # PRR-005) so main's CONFIG ERROR contract (print + exit 2, never a
    # raw traceback) covers admission misconfiguration too — the loader's
    # own validation cannot see the derived budget arithmetic.
    try:
        admission.configure(
            total_tokens=2 * cfg.max_host_powershell,
            light_reserve=cfg.admission.light_reserve,
            wait_s=cfg.admission.wait_s,
            light_wait_s=cfg.admission.light_wait_s,
        )
    except ValueError as exc:
        raise ConfigError(f"admission: {exc}") from None
    _mcp = MCPServer(
        "hyperv_mcp",
        instructions=_INSTRUCTIONS,
        token_verifier=_http_token_verifier,
        auth=auth,
        version=VERSION,
        lifespan=_make_tool_limiter_lifespan(cfg.max_host_powershell),
        extensions=[operations.tasks_extension(
            cfg,
            gate_fn=_lease_gate,
            tool_fn_resolver=_tool_fn_resolver,
            runner_slots=_runner_slots,
            preflight_fn=_operations_task_preflight,
        )],
    )
    _register_tools(cfg, _mcp)
    _startup_banner(cfg)
    CFG = cfg
    _bootstrapped = True
    return cfg


def _startup_banner(cfg: Config) -> None:
    # The Hyper-V target line prints FIRST and unconditionally: unrestricted
    # mode early-returns below, and remote lab deployments are exactly the
    # unrestricted ones (issue #43) — the target must never be silenced.
    # Issue #57: these lines land in the controller's redirected per-user log
    # (stdio_proxy spawns the controller with stdout=log, stderr=STDOUT), so
    # they carry the same ISO-8601 UTC prefix as every other controller log
    # line — a per-file helper left the banner unprefixed.
    target = cfg.hyperv.host
    if target:
        logemit.log_line(
            f"[hyperv-mcp] Hyper-V target: remote host {target} "
            "(run `hyperv-mcp --check-env` to verify target reachability)",
        )
    else:
        logemit.log_line("[hyperv-mcp] Hyper-V target: local host")
    logemit.log_line(f"[hyperv-mcp] policy: {cfg.policy_summary()}")
    # Issue #22: the durable state store is always on. Print where it lives so
    # an operator can find (and back up, or delete) it.
    logemit.log_line(
        f"[hyperv-mcp] state store: {statestore.resolve_state_db_path(cfg)}"
    )
    if cfg.unrestricted:
        logemit.log_line(
            "[hyperv-mcp] WARNING: UNRESTRICTED mode — every policy axis is "
            "fully open and destructive operations are category-enabled. "
            "Only appropriate on disposable lab hosts.",
        )
        return
    configured = cfg.configured_axes()
    if configured:
        logemit.log_line(
            f"[hyperv-mcp] INFO: configured axes (deny-by-default outside "
            f"each allowlist): {', '.join(configured)}",
        )
    else:
        logemit.log_line(
            "[hyperv-mcp] NOTE: every policy axis is currently DENIED. "
            "Set HYPERV_MCP_CONFIG or HYPERV_MCP_UNRESTRICTED=1 to allow work.",
        )
    # A "*" pattern or a drive-root entry means the axis is effectively
    # fully open even though it is "configured" — keep a WARNING for it.
    if "*" in cfg.allowed_vm_patterns:
        logemit.log_line(
            "[hyperv-mcp] WARNING: allowed_vm_patterns contains '*' — every "
            "VM on this host can be targeted.",
        )
    for axis in ("host_read_roots", "host_write_roots", "guest_read_roots", "guest_write_roots"):
        if any(r.rstrip("\\/").endswith(":") for r in getattr(cfg, axis)):
            logemit.log_line(
                f"[hyperv-mcp] WARNING: {axis} contains a drive root — the "
                "entire drive is within policy.",
            )



def _cfg() -> Config:
    """Config is guaranteed set once bootstrap() has run (tools only run then)."""
    assert CFG is not None
    return CFG


# ---------------------------------------------------------------------------
# server provenance (ENH-16)
# ---------------------------------------------------------------------------

# Probe script for the PowerShell child pswindows would spawn. Mentions three
# of the four probe markers plus ConvertTo-Json, so the compact JSON contract
# holds for both a real run and a stubbed run_ps.
_PROVENANCE_SCRIPT = (
    "[pscustomobject]@{ "
    "path = [System.Diagnostics.Process]::GetCurrentProcess().Path; "
    "edition = [string]$PSEdition; "
    "version = [string]$PSVersionTable.PSVersion.ToString(); "
    "psmodulepath = [string]$env:PSModulePath "
    "} | ConvertTo-Json -Compress"
)


def _git_revision() -> str:
    """Git revision of the source tree; 'unknown' on any failure (never raises).

    Probes only when the derived root itself contains a ``.git`` entry, so a
    pip-installed package sitting inside an unrelated repository cannot have
    its reported revision hijacked by that enclosing repository. Runs with the
    sanitized child environment: the git process cannot see server secrets or
    inherit GIT_DIR/GIT_WORK_TREE redirections (child_env strips both).
    """
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    if not os.path.exists(os.path.join(repo_root, ".git")):
        return "unknown"
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_root,
            env=pswindows.child_env(),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
            creationflags=pswindows.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    revision = proc.stdout.strip()
    if proc.returncode != 0 or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", revision):
        return "unknown"
    return revision


def _powershell_provenance(cfg: Config) -> dict[str, str]:
    """PowerShell path/edition/version/psmodulepath for the child process.

    Best effort: any probe failure falls back per field (path -> the
    executable pswindows would spawn, edition/version -> 'unknown',
    psmodulepath -> the 5.1 system module directory), so the result is always
    four non-empty strings and never raises.
    """
    answers = {"path": "", "edition": "", "version": "", "psmodulepath": ""}
    try:
        result = pswindows.run_ps(_PROVENANCE_SCRIPT, timeout_s=10)
    except pswindows.PowerShellBusy:
        # Pool saturation is a capacity condition, not missing provenance:
        # report it as such instead of the "unknown" fallback (PR review).
        answers["edition"] = "unknown (host PowerShell pool busy)"
        answers["version"] = "unknown (host PowerShell pool busy)"
        answers["psmodulepath"] = "unknown (host PowerShell pool busy)"
        answers["path"] = pswindows.find_powershell(cfg.host_powershell_path)
        return answers
    except Exception:
        result = None
    if result is not None and result.ok():
        try:
            payload = json.loads(result.stdout)
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            for key, value in payload.items():
                if key in answers and isinstance(value, str):
                    answers[key] = value
    if not answers["path"].strip():
        answers["path"] = pswindows.find_powershell(cfg.host_powershell_path)
    if not answers["edition"].strip():
        answers["edition"] = "unknown"
    if not answers["version"].strip():
        answers["version"] = "unknown"
    if not answers["psmodulepath"].strip():
        answers["psmodulepath"] = pswindows.PS51_SYSTEM_MODULES
    return answers


def _mcp_sdk_version() -> str:
    """Installed 'mcp' distribution version; 'unknown' if the distribution
    metadata is unavailable (failure-soft, matching the other provenance
    legs — never raises)."""
    try:
        return importlib.metadata.version("mcp")
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def _hyperv_target_block(cfg: Config) -> dict[str, Any]:
    """Effective Hyper-V target for hyperv_server_info (issue #43):
    local mode by default; the configured remote host when hyperv.host set."""
    host = cfg.hyperv.host
    return {"mode": "remote" if host else "local", "host": host}


def _server_info_payload(cfg: Config) -> dict[str, Any]:
    """Read-only runtime provenance payload for the hyperv_server_info tool."""
    return {
        "version": VERSION,
        "git_revision": _git_revision(),
        "powershell": _powershell_provenance(cfg),
        "hyperv_target": _hyperv_target_block(cfg),
        "config_path": cfg.config_path,
        "config_sha256": cfg.config_sha256,
        "mcp_sdk_version": _mcp_sdk_version(),
        "protocol_version": LATEST_PROTOCOL_VERSION,
        "feature_flags": {
            "unrestricted": cfg.unrestricted,
            "allow_inline_credentials": cfg.allow_inline_credentials,
            "verify_sha256": cfg.verify_sha256,
            "destructive": dataclasses.asdict(cfg.destructive),
        },
    }

# ---------------------------------------------------------------------------
# tool registration
# ---------------------------------------------------------------------------


    #: The built-in GUI-testing playbook (issue #134). It orders the interaction
#: paths BY SURFACE rather than by one global ranking, because the DevTools
#: protocol reaches web content that UI Automation cannot and UI Automation
#: reaches native windows that DevTools cannot. Registered as the
#: ``gui-testing-playbook`` MCP prompt.
_GUI_TESTING_PLAYBOOK = """# GUI Testing Playbook

How to drive a guest's graphical interface from this server, and how to verify
each step. Choose the path from the surface you are driving, not from a global
ranking: the DevTools protocol and UI Automation each reach things the other
cannot.

## Path selection

| Surface | First choice | Then |
|---|---|---|
| Web content of an Electron, WebView2, CEF or Chromium window | the DevTools protocol — start a relay with `kind="tcp"` (issue #135) and drive the page through `hyperv_cdp_targets` / `hyperv_cdp_eval` / `hyperv_cdp_input` / `hyperv_cdp_snapshot` (issue #127); the `http` kind still reaches just the `/json/*` endpoints | UI Automation with the application started with `--force-renderer-accessibility` (`hyperv_ui_find`, `hyperv_ui_invoke`), then console input |
| Native windows and controls, including native dialogs raised by an Electron application | UI Automation tools (`hyperv_ui_find`, `hyperv_ui_inspect`, `hyperv_ui_snapshot`, `hyperv_ui_act` -- the element state, snapshots and actions of #136 and #137) | console input |
| Anything before logon, on the secure desktop, or in WinPE | console tools | visual grounding |

To tell which surface a window is, read the foreground process from
`hyperv_ui_session_state` and check whether a DevTools target exists for it.
Keep the guest display at the size screenshots are taken at
(`hyperv_vm_set_resolution`, issue #125), so no scaling sits between a screenshot and a
click. Where a guest image can lock, sleep or hide a UAC prompt, pick the
test-image profile of #138 before driving it. Start a GUI application into the interactive session with
`hyperv_guest_start_interactive`; a process started through the ordinary
guest-execution tools runs in the PowerShell Direct remoting session and never
appears on the desktop.

## Verification

Verify after every action. Screenshot before you act and again after the
action settles (`hyperv_console_wait_frame_stable`, not a fixed sleep), and
confirm the observed change is the one you asked for. On the UI Automation
path the element result carries its own state block, so prefer asserting on
the returned state over taking another screenshot. If a step cannot be
verified, stop and report what you observed rather than continuing.

## Commit-click

For a click that commits something, use the commit guard on
`hyperv_console_click`: take a fresh screenshot, cite it with
`verified_frame_hash` (or cite a `verified_state_receipt` minted by a UI
Automation read after your last input), and pass `commit_guard=true`. The
guard refuses when console input has reached that VM since the capture, so a
stale image cannot commit a wrong target. Never assume focus from a prior
frame.

## Transient versus absent errors

The server classifies every failure. When a call fails, retry first: a
transport error carries `retryable` and `retry_after_ms` in the same envelope,
so retry the same call before drawing any conclusion. If the retry also
fails, list the prompts and tools your client actually sees, and read the
error class the envelope carries -- `hyperv_server_info` reports the
build's version and provenance, which tells you which server answered. A transient failure means the server
process or the guest transport was disturbed; an absent tool means the
capability is not registered or the policy denies it. Reporting a screen or a
tool as unavailable is the last step, never the first, and never on the
strength of one failed call.

## Evidence

Capture evidence as you go: the screenshot before and after each committed
action, the tool result envelopes, and the error class of anything that
failed. `hyperv_console_screenshot` with `save_path` writes the exact bytes it
returned, so the evidence and the observation cannot drift apart. A guest run
that produced nothing observable is not evidence that the step worked.
"""


def _register_tools(cfg: Config, mcp: MCPServer) -> None:
    """Register the full tool surface.

    Guest tools are defined in two mutually exclusive variants under the
    same source name: when allow_inline_credentials is set, the variant that
    accepts inline username/password parameters; otherwise the base variant.
    Exactly one variant registers per name (the branches are exclusive), so
    the runtime tool surface (names, parameters, docstrings) is identical
    across credential modes apart from those two parameters — pinned by
    test_server.py's inventory checks. mcp 2.x's typed @tool decorator
    returns the function it decorates, so the source-level conditional
    redefinition of each shared name is flagged by mypy as an incompatible
    redefinition; the ignores on the base-variant definitions below are
    intentional.
    """
    @mcp.prompt(name="gui-testing-playbook")
    def gui_testing_playbook() -> str:
        """How to drive a guest's graphical interface, and how to verify each
        step: which interaction path to take for the surface being driven,
        verify-after-every-action, the commit-guarded click discipline,
        transient-versus-absent errors, and evidence capture."""
        return _GUI_TESTING_PLAYBOOK

    creds_allowed = cfg.allow_inline_credentials

    def _vm_key(vm_name: str = "", vm_id: str = "") -> str:
        """The profile-match key for a call's target VM (issue #30).

        The caller's vm_name when given; else, for a GUID-only call, the
        canonical display name resolved from the GUID (the same resolution
        the guest leg itself performs). Fail-closed: when profiles ARE
        configured, an unresolvable GUID raises CredentialError instead of
        silently running the global admin against a profiled VM (a GUID
        string could even match a wildcard pattern, and a transient lookup
        failure followed by a successful guest resolution would otherwise
        swap identities mid-call). With ZERO profiles the degenerate case
        falls back exactly as at base — byte-identical legacy behavior
        (pinned by C26 both arms). A GUID that resolves to an empty name is
        treated as unresolvable.
        """
        if (vm_name or "").strip():
            return vm_name.strip()
        # Profiles-first (PRR-008): with no profiles configured nothing can
        # match, so skip the extra canonical-name resolution entirely — the
        # zero-profile path keeps base behavior byte-identically in outcome
        # and saves the host-PowerShell spawn the earlier draft added.
        if not _cfg().credential_profiles:
            return vm_id
        if not (vm_id or "").strip():
            return ""
        # Deliberately NARROW (PRR-003): a policy denial or a host fault is
        # not a credential problem — let vmident's own exceptions carry their
        # true error_class (policy/busy/transport) instead of masking them as
        # a credential refusal.
        try:
            resolved = vmident.resolve(_cfg(), vm_id=vm_id)
        except ValueError:
            # A genuinely unknown GUID is the credential-shaped unresolvable;
            # PolicyDenied/PowerShellBusy/transport propagate with their true
            # error_class instead of being masked as "credential" (PRR-003).
            resolved = None
        resolved_name = str(getattr(resolved, "name", "") or "").strip()
        if resolved_name:
            return resolved_name
        raise CredentialError(
            f"cannot resolve the canonical VM name for GUID {vm_id!r}; "
            "credential profiles are configured, so the call refuses "
            "rather than run the global admin against a profiled VM — "
            "address the VM by name or fix the host metadata"
        )

    def _cred_args(
        vm: str, u: str = "", p: str = "",
    ) -> credentials.CredentialSet:
        if creds_allowed and (u or p):
            return credentials.resolve_guest(vm_name=vm, username=u, password=p)
        return credentials.resolve_guest(vm_name=vm)

    def _audit(tool: str, vm: str, category: str, lease_ref: str | None = None):
        return auditlog.operation(tool=tool, vm_name=vm, category=category,
                                  lease_ref=lease_ref)

    def _image_meta_content(result: dict) -> list:
        """evidence.capture_evidence result -> [ImageContent, TextContent].

        The console layer already encoded this frame exactly once; those bytes
        are reused here rather than encoded again, and the metadata dict ships
        as the text sidecar. `image` is None when if_changed_from matched, so
        the unchanged frame ships as metadata alone — no image block.
        """
        image = result["image"]
        if image is None:
            return [result["meta"]]
        return [
            Image(data=image.encoded, format=image.pil_format).to_image_content(),
            result["meta"],
        ]

    def _run_guest_tool(
        tool: str, vm: str, category: str, fn, *args,
        cred_factory=None,
        audit_vm_name: str | Callable[[], str] = "",
        audit_job_id: str = "",
        audit_relay_id: str = "",
        **kwargs,
    ) -> Any:
        """Run a guest/transfer tool; every failure leaves as one envelope.

        cred_factory resolves credentials INSIDE the audited region so a
        CredentialError surfaces as an audited {ok:false,...,"credential"}
        envelope instead of escaping as a raw ToolError. Success shapes are
        unchanged; ok:false result dicts from module-level builders gain the
        retry fields and leave as isError CallToolResults (issue #9: one
        envelope with error_class/retryable/retry_after_ms for every tool,
        from the same errors.classify taxonomy the audit log uses).

        Audit-only kwargs (issue #10) — consumed here, never forwarded to
        fn: audit_vm_name (registry-resolved VM for by-id follow-ups that
        accept no vm_name argument), audit_job_id/audit_relay_id (the handle
        the call addresses). PRR-007: audit_vm_name may be a CALLABLE, and
        the by-id follow-ups pass one — the eager peek used to run
        statestore.open() (a write transaction) before this envelope existed
        and even for ids that were about to be refused; resolving it here is
        guarded, so a store failure reads as the honest empty name. Results
        that carry job_id/relay_id (start tools, and follow-ups echoing
        them) adopt them into the audit row after the call, the same way the
        resolved vm_name is adopted below.
        """
        if callable(audit_vm_name):
            try:
                audit_vm_name = str(audit_vm_name() or "")
            except Exception:
                audit_vm_name = ""
        op = auditlog.operation(
            tool=tool,
            vm_name=vm or audit_vm_name,
            category=category,
            job_id=audit_job_id or None,
            relay_id=audit_relay_id or None,
        )
        try:
            with op:
                if cred_factory is not None:
                    kwargs["cred"] = cred_factory()
                result = fn(*args, **kwargs)
                if isinstance(result, dict):
                    if result.get("exit_code") is not None:
                        op.exit_code = result["exit_code"]
                    op.ok = bool(result.get("ok", True))
                    op.error_class = str(result.get("error_class") or "")
                    # Issue #8 audit clause: a by-id call audited under an
                    # empty caller name adopts the RESOLVED display name
                    # (never fabricated — modules return ref.name; where a
                    # result carries none, the empty caller input stands).
                    # get_vm_info and vm_create results key the VM display
                    # name as `name`; every other wrapped result with a
                    # bare `name` key is also a VM name (audited grep).
                    display = result.get("vm_name") or result.get("name")
                    if not vm and display:
                        op.vm_name = str(display)
                    # Issue #10 audit clause: adopt the resource handle the
                    # result carries so start rows can be joined to the
                    # follow-up rows that address the same job/relay.
                    if result.get("job_id"):
                        op.job_id = str(result["job_id"])
                    if result.get("relay_id"):
                        op.relay_id = str(result["relay_id"])
                    if not op.ok:
                        # Enrich FIRST, then audit from the enriched dict so
                        # the audit's error_class is the envelope's by
                        # construction, never an independent default (issue
                        # #9 review PRR-003/PRR-004).
                        enriched = errors.enrich_failure(result)
                        op.error_class = enriched["error_class"]
                        return cast(dict, errors.failure_result(enriched))
                    op.error_class = str(result.get("error_class") or "")
                return result
        except UrlElicitationRequiredError:
            raise
        except Exception as exc:
            return errors.failure_result(errors.envelope(exc))

    # ---- server provenance ----------------------------------------------

    @mcp.tool()
    def hyperv_server_info() -> CallToolResult:
        """Read-only runtime provenance for this hyperv-mcp server process.

        Returns: {version, git_revision, powershell:{path, edition, version,
        psmodulepath}, config_path, config_sha256, mcp_sdk_version,
        protocol_version, feature_flags}. Never contains secrets.
        """
        try:
            with _audit("hyperv_server_info", "", "read"):
                return errors.success_result([_server_info_payload(cfg)])
        except UrlElicitationRequiredError:
            raise
        except Exception as exc:
            return errors.failure_result(errors.envelope(exc))

    # ---- VM lifecycle --------------------------------------------------

    @mcp.tool()
    def hyperv_list_vms() -> CallToolResult:
        """List all Hyper-V virtual machines and their current state.

        Returns: [{id, name, state, status, memory_mb, cpu_count, uptime_seconds}]
        (Deprecated PascalCase aliases Name/State/... are also included
        through the 0.2.x series.)
        """
        try:
            with _audit("hyperv_list_vms", "", "read"):
                return errors.success_result(list(lifecycle.list_vms(_cfg())))
        except UrlElicitationRequiredError:
            raise
        except Exception as exc:
            return errors.failure_result(errors.envelope(exc))

    @mcp.tool()
    def hyperv_get_vm_info(vm_name: str = "", vm_id: str = "") -> dict:
        """Get detailed info about a Hyper-V VM: state, generation, COM ports,
        network adapters, hard drives, checkpoint count, checkpoint type.

        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given

        Returns: {id, name, state, generation, memory_mb, cpu_count,
                  checkpoint_count, checkpoint_type, com_ports, network_adapters,
                  hard_drives, ...}
        """
        return _run_guest_tool(
            "hyperv_get_vm_info", vm_name, "read",
            lifecycle.get_vm_info, _cfg(), vm_name, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_start_vm(
        vm_name: str = "", vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
    ) -> dict:
        """Start a Hyper-V VM and wait until it reports Running.

        Idempotent: an already-running VM returns status "already_running".

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
            detach: Detach: report the accepted operation and finish in background
            idempotency_key: Optional caller-managed key for idempotent retries
        Returns: {status, vm_name, state}

        Failure: {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).        """
        return _run_guest_tool(
            "hyperv_start_vm", vm_name, "lifecycle",
            lifecycle.start_vm, _cfg(), vm_name, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_stop_vm(
        vm_name: str = "", method: str = "shutdown", confirm: bool = False, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
    ) -> dict:
        """Stop a Hyper-V VM and wait until it reaches the final state.

        Args:
            vm_name: Name of the VM
            method:  "shutdown" — graceful guest shutdown via Integration
                     Services, then waits for Off (default)
                     "shutdown-force" — force shutdown (data-loss risk)
                     "save" — suspend to disk (final state Saved)
                     "turnoff" — hard power-off
            confirm: Must be true (destructive.require_confirm)
            vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
            detach: Detach: report the accepted operation and finish in background
            idempotency_key: Optional caller-managed key for idempotent retries

        Returns: {status, vm_name, method, state}

        Failure: {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).        """
        return _run_guest_tool(
            "hyperv_stop_vm", vm_name, "destructive",
            lifecycle.stop_vm, _cfg(), vm_name,
            method=method, confirm=confirm, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_reset_vm(
        vm_name: str = "", confirm: bool = False, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
    ) -> dict:
        """Hard-reset a Hyper-V VM (power off immediately, start again) and
        wait until it reports Running. Equivalent to the physical reset button.

        Args:
            vm_name: Name of the VM
            confirm: Must be true (destructive.require_confirm)
            vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
            detach: Detach: report the accepted operation and finish in background
            idempotency_key: Optional caller-managed key for idempotent retries

        Returns: {status, vm_name, state}

        Failure: {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).        """
        return _run_guest_tool(
            "hyperv_reset_vm", vm_name, "destructive",
            lifecycle.reset_vm, _cfg(), vm_name, confirm=confirm, vm_id=vm_id,
        )

    # ---- checkpoints ----------------------------------------------------

    @mcp.tool()
    def hyperv_checkpoint_create(
        vm_name: str = "", checkpoint_name: str = "", vm_id: str = "", checkpoint_type: str = "",
        lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
    ) -> dict:
        """Create a checkpoint (snapshot) of a Hyper-V VM.

        With checkpoint_type set, the VM's CheckpointType setting is temporarily
        changed for the single Checkpoint-VM call and restored in the same
        script. On a timeout or cancellation the host kills the script before
        that restore can run: the setting may stay at the requested value, and
        the pre-call original is then unrecoverable from the tool result —
        repair from your own records, or set it deliberately with
        `Get-VM "<name>" | Set-VM -CheckpointType <value>`. A stranded Standard
        makes every later default (no-type) checkpoint memory-bearing. Both
        paths share a 600s budget; a large-VM checkpoint can still hit it.

        Args:
            vm_name:         Name of the VM
            checkpoint_name: Label (auto timestamp if omitted)
            vm_id:           Optional VM GUID; exactly one of vm_name/vm_id must be given
            checkpoint_type: "standard", "production", "production_only", or "" (default:
                             the VM's own setting). Production falls back to Standard on
                             guests without production-checkpoint support, and ProductionOnly
                             fails instead. A Standard checkpoint — including a Production
                             fallback — writes guest memory to the host checkpoint store:
                             it can persist secrets held in guest memory (for example an
                             autologon password).
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
            detach: Detach: report the accepted operation and finish in background
            idempotency_key: Optional caller-managed key for idempotent retries

        Returns: {status, vm_name, checkpoint_name} (+ checkpoint_type: the type you
        requested, and vm_checkpoint_type: the VM's pre-call CheckpointType setting, when a
        type was requested)

        Failure: {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).        """
        return _run_guest_tool(
            "hyperv_checkpoint_create", vm_name, "checkpoint",
            lifecycle.checkpoint_create, _cfg(), vm_name,
            checkpoint_name=checkpoint_name, vm_id=vm_id, checkpoint_type=checkpoint_type,
        )

    @mcp.tool()
    def hyperv_checkpoint_list(vm_name: str = "", vm_id: str = "") -> list:
        """List checkpoints of a Hyper-V VM.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
        Returns: [{name, type, created, parent_name}]
        """
        # list on success, {"ok": False, ...} envelope on failure (the one
        # list-returning tool routed through the envelope mapping).
        # Audit-attribution exclusion (PRR-005): rows are per-checkpoint and
        # carry no VM name, and the wrapper's adoption gate is dict-only, so
        # by-id calls here audit under the empty caller name — documented
        # permanent fallback, never a fabricated name.
        return _run_guest_tool(  # type: ignore[return-value]
            "hyperv_checkpoint_list", vm_name, "read",
            lifecycle.checkpoint_list, _cfg(), vm_name, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_checkpoint_restore(
        vm_name: str = "", checkpoint_name: str = "", confirm: bool = False, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
    ) -> dict:
        """Restore a VM to a checkpoint. ALL STATE SINCE THE CHECKPOINT IS
        DISCARDED. The VM ends in the state the checkpoint captured — most
        often Off for Production checkpoints and Saved/Running for Standard
        ones, but the reported state (and note) is always what was observed,
        never inferred from the checkpoint type.

        Args:
            vm_name:         Name of the VM
            checkpoint_name: Name of the checkpoint to restore
            confirm:         Must be true (destructive.require_confirm)
            vm_id:           Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
            detach: Detach: report the accepted operation and finish in background
            idempotency_key: Optional caller-managed key for idempotent retries

        Returns: {status, vm_name, checkpoint_name, state, note}

        Failure: {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).        """
        return _run_guest_tool(
            "hyperv_checkpoint_restore", vm_name, "destructive",
            lifecycle.checkpoint_restore, _cfg(), vm_name,
            checkpoint_name=checkpoint_name, confirm=confirm, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_checkpoint_remove(
        vm_name: str = "", checkpoint_name: str = "", include_subtree: bool = False,
        confirm: bool = False, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
    ) -> dict:
        """Remove a checkpoint, optionally with its whole child subtree.
        Merged disks cannot be undone afterwards.

        Args:
            vm_name:         Name of the VM
            checkpoint_name: Name of the checkpoint to remove
            include_subtree: Also remove all child checkpoints
            confirm:         Must be true (destructive.require_confirm)
            vm_id:           Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
            detach: Detach: report the accepted operation and finish in background
            idempotency_key: Optional caller-managed key for idempotent retries

        Returns: {status, vm_name, checkpoint_name}

        Failure: {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).        """
        return _run_guest_tool(
            "hyperv_checkpoint_remove", vm_name, "destructive",
            lifecycle.checkpoint_remove, _cfg(), vm_name,
            checkpoint_name=checkpoint_name, include_subtree=include_subtree,
            confirm=confirm, vm_id=vm_id,
        )

    # ---- KD setup ---------------------------------------------------------

    if creds_allowed:

        @mcp.tool()
        def hyperv_configure_kdnet(
            vm_name: str = "", host_ip: str = "", port: int = 50000, key: str = "",
            reboot: bool = False, confirm: bool = False,
            username: str = "", password: str = "",
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        ) -> dict:
            """Configure KDNET (network kernel debugging) in a guest via
            PowerShell Direct + bcdedit. Returns kernel_attach_string for
            kd-mcp. Credentials come from the environment/credential file or
            the inline username/password Args entries (inline requires
            allow_inline_credentials=true).

            Args:
                vm_name:  Name of the VM
                host_ip:  Debugger host IP on the VM's vSwitch (IPv4/IPv6)
                port:     UDP port (1024-65535)
                key:      kdnet key a.b.c.d hex — auto-generated if omitted
                reboot:   Reboot the guest after configuring
                confirm:  Must be true (destructive.require_confirm)
                vm_id:    Optional VM GUID; exactly one of vm_name/vm_id must be given
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id

            Returns: {status, vm_name, host_ip, port, key,
                      kernel_attach_string, bcdedit_output, rebooting}
            Failure: {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            return _run_guest_tool(
                "hyperv_configure_kdnet", vm_name, "destructive",
                lifecycle.configure_kdnet, _cfg(), vm_name,
                host_ip=host_ip, port=port, key=key, reboot=reboot,
                confirm=confirm, vm_id=vm_id,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

        @mcp.tool()
        def hyperv_configure_kdcom(
            vm_name: str = "", pipe_name: str = "", com_port: int = 1,
            reboot: bool = False, confirm: bool = False,
            username: str = "", password: str = "",
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        ) -> dict:
            """Configure COM-port/named-pipe kernel debugging. Maps the VM COM
            port to a host named pipe (VM must be Off/Saved) and runs bcdedit
            in the guest. Use only when KDNET is unavailable.

            Args:
                vm_name:   Name of the VM
                pipe_name: Named pipe path — auto-generated if omitted
                com_port:  1 or 2 (default 1)
                confirm:   Must be true (destructive.require_confirm)
                vm_id:     Optional VM GUID; exactly one of vm_name/vm_id must be given
                reboot: Reboot the guest after configuring
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id

            Returns: {status, vm_name, com_port, pipe_path,
                      kernel_attach_string, bcdedit_output, rebooting}
            Failure: {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            return _run_guest_tool(
                "hyperv_configure_kdcom", vm_name, "destructive",
                lifecycle.configure_kdcom, _cfg(), vm_name,
                pipe_name=pipe_name, com_port=com_port, reboot=reboot,
                confirm=confirm, vm_id=vm_id,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

        @mcp.tool()
        def hyperv_guest_start_interactive(
            vm_name: str = "", command: str = "", args: list[str] | None = None,
            cwd: str | None = None, timeout_ms: int = 60000,
            confirm: bool = False,
            username: str = "", password: str = "",
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        ) -> dict:
            """Start a process in the guest's INTERACTIVE session.

            A process started through the ordinary guest-execution tools runs
            in the PowerShell Direct remoting logon session, so it never
            appears on the console desktop and neither console input nor the
            UI Automation helper can reach it. This registers a one-shot
            scheduled task with an interactive principal for the currently
            logged-on user, runs it, returns the started process id and its
            session id, and unregisters the task on every path. Starting an
            Electron application with ``--force-renderer-accessibility``
            through this tool is the deterministic route to a Chromium
            accessibility tree the UI Automation tools can read.

            Refuses with ``no_interactive_session`` (registering nothing) when
            no user is logged on, and with ``not_started`` when the process
            cannot be observed after the run. A cleanup failure is reported as
            ``unregistered: false`` plus ``cleanup_error`` and never hides an
            already-started process id.

            Policy: the same guest-execution destructive category as the other
            process-starting tools, because the task runs with the interactive
            user's highest run level.

            Args:
                vm_name: Name of the VM
                command: The GUI executable to launch in the guest's interactive session
                args: Argument list passed to the command
                cwd: Working directory for the launched process
                timeout_ms: Per-call timeout in milliseconds
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                confirm: Must be true (the tool's destructive category + require_confirm)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id

            Returns: {ok, pid, session_id, vm_name, unregistered} (+ cleanup_error when the cleanup failed) or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_start_interactive", vm_name, "exec",
                guestexec.start_interactive, _cfg(), vm_name, command, args, cwd,
                timeout_ms=timeout_ms, confirm=confirm, vm_id=vm_id,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )


    else:

        @mcp.tool()
        def hyperv_configure_kdnet(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", host_ip: str = "", port: int = 50000, key: str = "",
            reboot: bool = False, confirm: bool = False, vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        ) -> dict:
            """Configure KDNET (network kernel debugging) in a guest via
            PowerShell Direct + bcdedit. Returns kernel_attach_string for
            kd-mcp. Credentials come from HYPERV_GUEST_USERNAME +
            HYPERV_GUEST_PASSWORD (or HYPERV_GUEST_PASSWORD_FILE).

            Args:
                vm_name:  Name of the VM
                host_ip:  Debugger host IP on the VM's vSwitch (IPv4/IPv6)
                port:     UDP port (1024-65535)
                key:      kdnet key a.b.c.d hex — auto-generated if omitted
                reboot:   Reboot the guest after configuring
                confirm:  Must be true (destructive.require_confirm)
                vm_id:    Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id

            Returns: {status, vm_name, host_ip, port, key,
                      kernel_attach_string, bcdedit_output, rebooting}
            Failure: {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            return _run_guest_tool(
                "hyperv_configure_kdnet", vm_name, "destructive",
                lifecycle.configure_kdnet, _cfg(), vm_name,
                host_ip=host_ip, port=port, key=key, reboot=reboot,
                confirm=confirm, vm_id=vm_id,
                cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )

        @mcp.tool()
        def hyperv_configure_kdcom(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", pipe_name: str = "", com_port: int = 1,
            reboot: bool = False, confirm: bool = False, vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        ) -> dict:
            """Configure COM-port/named-pipe kernel debugging. Maps the VM COM
            port to a host named pipe (VM must be Off/Saved) and runs bcdedit
            in the guest. Credentials come from HYPERV_GUEST_USERNAME +
            HYPERV_GUEST_PASSWORD (or HYPERV_GUEST_PASSWORD_FILE).

            Args:
                vm_name:   Name of the VM
                pipe_name: Named pipe path — auto-generated if omitted
                com_port:  1 or 2 (default 1)
                confirm:   Must be true (destructive.require_confirm)
                vm_id:     Optional VM GUID; exactly one of vm_name/vm_id must be given
                reboot: Reboot the guest after configuring
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id

            Returns: {status, vm_name, com_port, pipe_path,
                      kernel_attach_string, bcdedit_output, rebooting}
            Failure: {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            return _run_guest_tool(
                "hyperv_configure_kdcom", vm_name, "destructive",
                lifecycle.configure_kdcom, _cfg(), vm_name,
                pipe_name=pipe_name, com_port=com_port, reboot=reboot,
                confirm=confirm, vm_id=vm_id,
                cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )

    # ---- guest execution ------------------------------------------------

    if creds_allowed:

        @mcp.tool()
        def hyperv_guest_run_ps(
            vm_name: str = "", script: str = "", timeout_ms: int = 60000,
            elevated: bool = False, confirm: bool = False,
            username: str = "", password: str = "",
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
        on_timeout: str = "",
        ) -> dict:
            """Run a PowerShell script inside a guest via PowerShell Direct.
            stdout/stderr are SEPARATE (0.2.0 change); exit codes are real.
            elevated=true runs at High IL via UAC RunAs (merged streams; needs
            destructive.elevated_exec + confirm).

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                script: PowerShell script text to run in the guest
                on_timeout: "" (default) or "job" — on host timeout while
                    the guest process is still running, promote the call to a
                    managed job (the script runs EXACTLY ONCE through the job
                    lane) and return its handle instead of a timeout error
                timeout_ms: Per-call timeout in milliseconds
                elevated: Run elevated in the guest (destructive.elevated_exec + confirm)
                confirm: Must be true (the tool's destructive category + require_confirm)
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries

            Returns: {ok, exit_code, stdout, stderr, timed_out, truncated}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_run_ps", vm_name, "exec",
                guestexec.guest_run_ps, _cfg(), vm_name, script,
                timeout_ms=timeout_ms, elevated=elevated, confirm=confirm,
                vm_id=vm_id, on_timeout=on_timeout,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

        @mcp.tool()
        def hyperv_guest_run(
            vm_name: str = "", command: str = "", args: list[str] | None = None,
            cwd: str | None = None, timeout_ms: int = 60000,
            elevated: bool = False, confirm: bool = False,
            username: str = "", password: str = "",
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
        ) -> dict:
            """Run an executable inside a guest via PowerShell Direct.
            Separate stdout/stderr, real exit codes. elevated=true needs
            destructive.elevated_exec + confirm.

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                command: The executable or shell command to run in the guest
                args: Argument list passed to the command
                cwd: Working directory for the guest command
                timeout_ms: Per-call timeout in milliseconds
                elevated: Run elevated in the guest (destructive.elevated_exec + confirm)
                confirm: Must be true (the tool's destructive category + require_confirm)
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries

            Returns: {ok, exit_code, stdout, stderr, timed_out, truncated}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_run", vm_name, "exec",
                guestexec.guest_run, _cfg(), vm_name, command, args, cwd,
                timeout_ms=timeout_ms, elevated=elevated, confirm=confirm,
                vm_id=vm_id, cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

        @mcp.tool()
        def hyperv_guest_put(
            vm_name: str = "", local_path: str = "", remote_path: str = "",
            confirm: bool = False, verify: bool | None = None,
            username: str = "", password: str = "",
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
        ) -> dict:
            """Copy a host file into a guest via PowerShell Direct. Staged
            rename, parent dirs created, optional SHA-256 verification
            (verify=True, or config verify_sha256). Needs guest_write policy.

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                local_path: Path on the host (policy-checked against host roots)
                remote_path: Path in the guest filesystem
                confirm: Must be true (the tool's destructive category + require_confirm)
                verify: Verify the transferred bytes with SHA-256 after the copy
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries

            Returns: {ok, bytes_copied, sha256_local?, sha256_remote?}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_put", vm_name, "transfer",
                filetransfer.guest_put, _cfg(), vm_name, local_path, remote_path,
                confirm=confirm, verify=verify, vm_id=vm_id,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

        @mcp.tool()
        def hyperv_guest_get(
            vm_name: str = "", remote_path: str = "", local_path: str = "",
            verify: bool | None = None,
            username: str = "", password: str = "",
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
        ) -> dict:
            """Copy a guest file to the host via PowerShell Direct. Staged
            rename, local parent dirs created, optional SHA-256 verification.

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                remote_path: Path in the guest filesystem
                local_path: Path on the host (policy-checked against host roots)
                verify: Verify the transferred bytes with SHA-256 after the copy
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries

            Returns: {ok, bytes_copied, sha256_local?, sha256_remote?}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_get", vm_name, "transfer",
                filetransfer.guest_get, _cfg(), vm_name, remote_path, local_path,
                verify=verify, vm_id=vm_id,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

        @mcp.tool()
        def hyperv_guest_read_file(
            vm_name: str = "", remote_path: str = "", max_bytes: int = 262144,
            username: str = "", password: str = "",
            vm_id: str = "",
        ) -> dict:
            """Read up to max_bytes of a guest file (base64). Bounded stream
            read; max_bytes must be >= 1.

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                remote_path: Path in the guest filesystem
                max_bytes: Read cap in bytes (bounded stream read)
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)

            Returns: {ok, content_b64, bytes_read, truncated}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_read_file", vm_name, "transfer",
                filetransfer.guest_read_file, _cfg(), vm_name, remote_path, max_bytes,
                vm_id=vm_id, cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

        @mcp.tool()
        def hyperv_guest_list_dir(
            vm_name: str = "", remote_path: str = "",
            username: str = "", password: str = "",
            vm_id: str = "",
        ) -> dict:
            """List a directory in the guest.

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                remote_path: Path in the guest filesystem
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)

            Returns: {ok, entries: [{name, is_dir, size_bytes, modified}]}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_list_dir", vm_name, "transfer",
                filetransfer.guest_list_dir, _cfg(), vm_name, remote_path,
                vm_id=vm_id, cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

    else:

        @mcp.tool()
        def hyperv_guest_run_ps(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", script: str = "", timeout_ms: int = 60000,
            elevated: bool = False, confirm: bool = False, vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
        on_timeout: str = "",
        ) -> dict:
            """Run a PowerShell script inside a guest via PowerShell Direct.
            stdout/stderr are SEPARATE (0.2.0 change); exit codes are real.
            Credentials: HYPERV_GUEST_USERNAME / HYPERV_GUEST_PASSWORD /
            HYPERV_GUEST_PASSWORD_FILE. elevated=true needs
            destructive.elevated_exec + confirm.

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                script: PowerShell script text to run in the guest
                on_timeout: "" (default) or "job" — on host timeout while
                    the guest process is still running, promote the call to a
                    managed job (the script runs EXACTLY ONCE through the job
                    lane) and return its handle instead of a timeout error
                timeout_ms: Per-call timeout in milliseconds
                elevated: Run elevated in the guest (destructive.elevated_exec + confirm)
                confirm: Must be true (the tool's destructive category + require_confirm)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries
            Returns: {ok, exit_code, stdout, stderr, timed_out, truncated}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_run_ps", vm_name, "exec",
                guestexec.guest_run_ps, _cfg(), vm_name, script,
                timeout_ms=timeout_ms, elevated=elevated, confirm=confirm,
                vm_id=vm_id, on_timeout=on_timeout,
                cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )

        @mcp.tool()
        def hyperv_guest_run(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", command: str = "", args: list[str] | None = None,
            cwd: str | None = None, timeout_ms: int = 60000,
            elevated: bool = False, confirm: bool = False, vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
        ) -> dict:
            """Run an executable inside a guest via PowerShell Direct.
            Separate stdout/stderr, real exit codes. Credentials:
            HYPERV_GUEST_USERNAME / HYPERV_GUEST_PASSWORD /
            HYPERV_GUEST_PASSWORD_FILE. elevated=true needs
            destructive.elevated_exec + confirm.

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                command: The executable or shell command to run in the guest
                args: Argument list passed to the command
                cwd: Working directory for the guest command
                timeout_ms: Per-call timeout in milliseconds
                elevated: Run elevated in the guest (destructive.elevated_exec + confirm)
                confirm: Must be true (the tool's destructive category + require_confirm)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries
            Returns: {ok, exit_code, stdout, stderr, timed_out, truncated}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_run", vm_name, "exec",
                guestexec.guest_run, _cfg(), vm_name, command, args, cwd,
                timeout_ms=timeout_ms, elevated=elevated, confirm=confirm,
                vm_id=vm_id, cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )

        @mcp.tool()
        def hyperv_guest_put(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", local_path: str = "", remote_path: str = "",
            confirm: bool = False, verify: bool | None = None, vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
        ) -> dict:
            """Copy a host file into a guest via PowerShell Direct. Staged
            rename, parent dirs created, optional SHA-256 verification.
            Needs guest_write policy + confirm.

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                local_path: Path on the host (policy-checked against host roots)
                remote_path: Path in the guest filesystem
                confirm: Must be true (the tool's destructive category + require_confirm)
                verify: Verify the transferred bytes with SHA-256 after the copy
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries
            Returns: {ok, bytes_copied, sha256_local?, sha256_remote?}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_put", vm_name, "transfer",
                filetransfer.guest_put, _cfg(), vm_name, local_path, remote_path,
                confirm=confirm, verify=verify, vm_id=vm_id,
                cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )

        @mcp.tool()
        def hyperv_guest_get(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", remote_path: str = "", local_path: str = "",
            verify: bool | None = None, vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
        ) -> dict:
            """Copy a guest file to the host via PowerShell Direct. Staged
            rename, local parent dirs created, optional SHA-256 verification.

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                remote_path: Path in the guest filesystem
                local_path: Path on the host (policy-checked against host roots)
                verify: Verify the transferred bytes with SHA-256 after the copy
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries
            Returns: {ok, bytes_copied, sha256_local?, sha256_remote?}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_get", vm_name, "transfer",
                filetransfer.guest_get, _cfg(), vm_name, remote_path, local_path,
                verify=verify, vm_id=vm_id, cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )

        @mcp.tool()
        def hyperv_guest_read_file(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", remote_path: str = "", max_bytes: int = 262144,
            vm_id: str = "",
        ) -> dict:
            """Read up to max_bytes of a guest file (base64). Bounded stream
            read; max_bytes must be >= 1.

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                remote_path: Path in the guest filesystem
                max_bytes: Read cap in bytes (bounded stream read)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            Returns: {ok, content_b64, bytes_read, truncated}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_read_file", vm_name, "transfer",
                filetransfer.guest_read_file, _cfg(), vm_name, remote_path, max_bytes,
                vm_id=vm_id, cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )

        @mcp.tool()
        def hyperv_guest_list_dir(vm_name: str = "", remote_path: str = "", vm_id: str = "") -> dict:  # type: ignore[misc]  # dual registration — see _register_tools
            """List a directory in the guest.

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                remote_path: Path in the guest filesystem
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            Returns: {ok, entries: [{name, is_dir, size_bytes, modified}]}
            or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_list_dir", vm_name, "transfer",
                filetransfer.guest_list_dir, _cfg(), vm_name, remote_path,
                vm_id=vm_id, cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )


        @mcp.tool()
        def hyperv_guest_start_interactive(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", command: str = "", args: list[str] | None = None,
            cwd: str | None = None, timeout_ms: int = 60000,
            confirm: bool = False,
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        ) -> dict:
            """Start a process in the guest's INTERACTIVE session.

            A process started through the ordinary guest-execution tools runs
            in the PowerShell Direct remoting logon session, so it never
            appears on the console desktop and neither console input nor the
            UI Automation helper can reach it. This registers a one-shot
            scheduled task with an interactive principal for the currently
            logged-on user, runs it, returns the started process id and its
            session id, and unregisters the task on every path. Starting an
            Electron application with ``--force-renderer-accessibility``
            through this tool is the deterministic route to a Chromium
            accessibility tree the UI Automation tools can read.

            Refuses with ``no_interactive_session`` (registering nothing) when
            no user is logged on, and with ``not_started`` when the process
            cannot be observed after the run. A cleanup failure is reported as
            ``unregistered: false`` plus ``cleanup_error`` and never hides an
            already-started process id.

            Policy: the same guest-execution destructive category as the other
            process-starting tools, because the task runs with the interactive
            user's highest run level.

            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                command: The GUI executable to launch in the guest's interactive session
                args: Argument list passed to the command
                cwd: Working directory for the launched process
                timeout_ms: Per-call timeout in milliseconds
                confirm: Must be true (the tool's destructive category + require_confirm)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id

            Returns: {ok, pid, session_id, vm_name, unregistered} (+ cleanup_error when the cleanup failed) or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
            """
            return _run_guest_tool(
                "hyperv_guest_start_interactive", vm_name, "exec",
                guestexec.start_interactive, _cfg(), vm_name, command, args, cwd,
                timeout_ms=timeout_ms, confirm=confirm, vm_id=vm_id,
                cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )


    # ---- victim execution (env-only credentials, never elevated) --------

    @mcp.tool()
    def hyperv_victim_run(
        vm_name: str = "", command: str = "", args: list[str] | None = None,
        cwd: str | None = None, timeout_ms: int = 60000, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Run an executable in the guest as the unprivileged victim account
        (Medium IL). Credentials: HYPERV_GUEST_VICTIM_USERNAME /
        HYPERV_GUEST_VICTIM_PASSWORD / HYPERV_GUEST_VICTIM_PASSWORD_FILE.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            command: The executable or shell command to run in the guest
            args: Argument list passed to the command
            cwd: Working directory for the guest command
            timeout_ms: Per-call timeout in milliseconds
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, exit_code, stdout, stderr, timed_out, truncated}
        or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        """
        return _run_guest_tool(
            "hyperv_victim_run", vm_name, "victim",
            guestexec.victim_run, _cfg(), vm_name, command, args, cwd,
            timeout_ms=timeout_ms, vm_id=vm_id,
            cred_factory=lambda: credentials.resolve_victim(vm_name=_vm_key(vm_name, vm_id)),
        )

    @mcp.tool()
    def hyperv_victim_run_ps(
        vm_name: str = "", script: str = "", timeout_ms: int = 60000, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Run a PowerShell script in the guest as the unprivileged victim
        account (Medium IL). Victim credentials from environment only.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            script: PowerShell script text to run in the guest
            timeout_ms: Per-call timeout in milliseconds
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, exit_code, stdout, stderr, timed_out, truncated}
        or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        """
        return _run_guest_tool(
            "hyperv_victim_run_ps", vm_name, "victim",
            guestexec.victim_run_ps, _cfg(), vm_name, script,
            timeout_ms=timeout_ms, vm_id=vm_id,
            cred_factory=lambda: credentials.resolve_victim(vm_name=_vm_key(vm_name, vm_id)),
        )

    # ---- console (WMI screenshot / keyboard / mouse) --------------------
    # Image-returning tools (screenshot/wait_frame_change/capture_sequence)
    # return a LIST [Image, meta_dict] on success and the failure envelope
    # (as a CallToolResult) on failure, so the success shape is uniformly
    # image content + a metadata text block (the SDK converts the list:
    # ImageContent + TextContent). Input tools use the {ok,...} envelope on
    # success; every failure leaves as the shared failure envelope
    # (+ holder on busy).

    def _detached_operation() -> bool:
        """True when this call runs inside a DETACHED operation.

        The detached runner persists the TEXT blocks of a tool result, so
        an image that travelled only as an image content block is lost from
        the stored result. The synchronous path already delivers the image,
        so the base64 copy is added there only.
        """
        try:
            return bool(operations._current_op_id.get(""))
        except Exception:  # noqa: BLE001 - the seam is best-effort
            return False

    def _run_grounding_tool(tool: str, vm: str, target: str,
                            region: list[int] | None, vm_id: str,
                            confirm: bool | None) -> Any:
        """Dispatch one grounding tool (issue #46).

        The LOCATE leg is a read: it never dispatches input. The CLICK leg
        rides the console input path, so the MODULE gates it on the
        console_input destructive category and on an UNCONDITIONAL confirm -
        the coordinates are model-proposed, and the destructive policy's
        require_confirm switch must not be able to waive that. The module
        gates them before the capture, so a click the operator has not
        enabled never costs a frame, a backend round trip or an egress.

        The grounding module writes its own audit row (the bounded target
        and the structured result), so this wrapper does not add a second
        row for the same call.
        """
        from . import grounding  # late import: grounding imports console

        cfg = _cfg()
        try:
            # The vm_lock scope resolver reads the CURRENT TOOL name, so
            # the grounding click's call row must carry the `console` scope
            # this PR declares for it. The context is CONTEXT-ONLY: the
            # grounding module writes its own audit row, so opening an
            # operation here would duplicate it.
            with auditlog.tool_context(tool):
                if confirm is None:
                    answer = grounding.locate(cfg, vm, target, region=region,
                                              vm_id=vm_id)
                else:
                    answer = grounding.click_target(cfg, vm, target,
                                                    region=region,
                                                    vm_id=vm_id,
                                                    confirm=confirm)
        except Exception as exc:
            # An invalid region, a missing confirmation and a disabled
            # console_input category are the repository's SHARED faults:
            # they leave as a failure envelope carrying the shared error
            # class, never as a grounding status.
            return errors.failure_result(errors.envelope(exc))
        # The composite click's POST-CLICK frame travels as image content, so
        # the caller sees what the screen looks like after the click (the
        # pre-click observation stays in the metadata's frame block).
        final = answer.pop("final_frame", None)
        if final is not None:
            # The image travels as image content always, and as a base64
            # field in the metadata ONLY inside a DETACHED operation: the
            # detached runner persists the metadata text, so an image that
            # lived only in an image content block would be lost from the
            # stored result. The synchronous path already carries the image,
            # and a frame's worth of base64 there would bloat every
            # ordinary result.
            if _detached_operation():
                answer["final_frame_png_b64"] = base64.b64encode(
                    final.encoded).decode("ascii")
            return errors.success_result([
                Image(data=final.encoded, format=final.pil_format)
                .to_image_content(),
                answer,
            ])
        # The locate's ANNOTATED CROP travels as image content: the region
        # the model searched, with the agreed point marked on it, so the
        # caller can see what the answer refers to.
        crop = answer.pop("annotated_crop", None)
        if crop:
            # The same reason as the post-click frame above: the evidence
            # travels in the metadata only for a DETACHED operation.
            if _detached_operation():
                answer["annotated_crop_png_b64"] = base64.b64encode(
                    crop).decode("ascii")
            return errors.success_result([
                Image(data=crop, format="png").to_image_content(),
                answer,
            ])
        if not answer.get("ok", True):
            # A module-built ok:false answer is a FAILURE, and every other
            # tool in this repository delivers one through failure_result
            # (see _run_console_tool and _run_guest_tool): that is the only
            # mechanism by which a failure is visible at the protocol level
            # (errors.failure_result). Returning the bare dict left the
            # caller with is_error unset, so a `not_found`, an `unavailable`
            # and a click that never happened all reached an MCP client as
            # successes.
            return cast(dict, errors.failure_result(
                errors.enrich_failure(answer)))
        return answer

    def _run_console_tool(tool: str, vm: str, category: str, fn, *args, **kwargs) -> Any:
        op = _audit(tool, vm, category)
        try:
            with op:
                result = fn(*args, **kwargs)
                # Issue #8 audit clause (PRR-004): a by-id call audited under
                # an empty caller name adopts the RESOLVED display name the
                # console module returns; never fabricated.
                if isinstance(result, dict):
                    display = result.get("vm_name") or result.get("name")
                    if not vm and display:
                        op.vm_name = str(display)
                    op.ok = bool(result.get("ok", True))
                    if not op.ok:
                        # Same contract as _run_guest_tool: module-built
                        # ok:false dicts leave as enriched failure envelopes
                        # with the audit class derived from them.
                        enriched = errors.enrich_failure(result)
                        op.error_class = enriched["error_class"]
                        return cast(dict, errors.failure_result(enriched))
                    # issue #133 AC1: a successful VM-addressing console
                    # result reports the seconds since this process' last
                    # console input to that VM (all-identity lookup in
                    # console.input_idle_s; omitted before any input ever).
                    idle = console.input_idle_s(
                        vm or str(result.get("vm_name") or ""),
                        str(kwargs.get("vm_id") or ""))
                    if idle is not None:
                        result = dict(result)
                        result["input_idle_s"] = idle
                return result
        except UrlElicitationRequiredError:
            raise
        except Exception as exc:
            return errors.failure_result(errors.envelope(exc))

    def _multi_lease_gate(plans: list) -> dict | None:
        """issue #132 AC4: per-plan lease gate for hyperv_console_sequence_multi.

        Mirrors _lease_gate's arms once per plan (presented lease ->
        authorize; absent + leases.required -> lease_required; otherwise ->
        assert_unleased against that plan's resolved VM). ANY refusal returns
        the envelope BEFORE a single thread starts — a partial plan on one VM
        is unwanted guest state. The tools are _SELF_GATED_TOOLS precisely so
        this per-plan decision replaces the generic single-hint gate (which
        cannot express one lease per VM)."""
        cfg = _cfg()
        agent = auditlog.current_agent_id()
        required = bool(getattr(cfg.leases, "required", False))
        for i, plan in enumerate(plans or []):
            if not isinstance(plan, dict):
                return {"ok": False, "error": f"plan {i}: object required",
                        "error_class": "invalid"}
            vm_name = str(plan.get("vm_name") or "")
            vm_id = str(plan.get("vm_id") or "")
            lease_id = str(plan.get("lease_id") or "")
            raw_token = plan.get("fencing_token") or 0
            try:
                token = int(raw_token)
            except (TypeError, ValueError):
                return {"ok": False,
                        "error": "fencing_token must be an integer",
                        "error_class": "invalid"}
            if lease_id:
                try:
                    leases.authorize(cfg, lease_id, token, agent, "console",
                                     vm_hint=vm_id, vm_name_hint=vm_name)
                except (leases.LeaseError, policy.PolicyDenied) as exc:
                    return errors.envelope(exc)
                continue
            if required:
                return {
                    "ok": False,
                    "error": (
                        f"plan {i} needs a lease on this shared controller: "
                        "acquire one with hyperv_lease_acquire and pass "
                        "lease_id and fencing_token per plan"),
                    "error_class": "lease_required",
                }
            try:
                if vm_name and not vm_id:
                    if not leases.candidates_exist_by_name(cfg, vm_name, agent):
                        continue
                    try:
                        ref = vmident.resolve(cfg, vm_name=vm_name)
                        vm_id = ref.id
                    except Exception:
                        leases.assert_unleased(cfg, agent, "console",
                                               vm_name_hint=vm_name)
                        continue
                if vm_id or vm_name:
                    leases.assert_unleased(cfg, agent, "console",
                                           vm_hint=vm_id,
                                           vm_name_hint=vm_name)
            except (leases.LeaseError, policy.PolicyDenied) as exc:
                return errors.envelope(exc)
        return None

    @mcp.tool()
    def hyperv_console_sequence_multi(
        plans: list[dict] | None = None, barriers: list[str] | None = None,
        timeout_s: int = 60, width: int = 640, height: int = 480,
    ) -> dict:
        """Run coordinated console steps on two or more VMs with named
        barriers and host-clock timestamps (issue #132).

        plans is a list of 1..8 per-VM plan objects, each
        {vm_name?, vm_id?, steps, lease_id?, fencing_token?}: exactly one of
        vm_name/vm_id must be given, steps uses the hyperv_console_sequence
        grammar (same step kinds, same 50-step bound, same wait budgets), and
        a plan may carry a `{"action": "barrier", "name": ...}` marker step
        whose name must come from the top-level `barriers` list. barriers is
        a list of unique names; every plan must reference every barrier
        exactly once in the same order (full rendezvous — partial or
        reordered participation is refused before any dispatch).

        Semantics: no step after a barrier starts on any VM until every plan
        has reached it; every step result carries host monotonic_ns +
        wall_utc timestamps stamped at its real start/finish; a step failure
        on any VM stops all VMs at their next step (remaining steps report
        skipped: true, never dispatched); all per-plan lease checks run
        BEFORE any input (a lease failure refuses the whole plan). request_key
        is deliberately absent (cross-VM UNKNOWN replay semantics under one
        key are unsound — deferral documented in issue #132). Policy:
        console_input. Non-detachable; audit: one row per plan call.

        Args:
            plans: List of 1..8 per-VM plan objects (vm identity, steps,
                optional per-plan lease citation)
            barriers: Ordered list of unique barrier names every plan joins
            timeout_s: Overall coordinator deadline in seconds
            width: Requested snapshot width for per-step engine legs
            height: Requested snapshot height for per-step engine legs
        Returns: {ok, results: [{vm_name, ok, steps: [{index, action, ok,
            monotonic_ns, wall_utc, ...}]}], barriers} or
            {ok: false, error, error_class, ...} (whole-plan refusal)
        """
        def _body():
            gate = _multi_lease_gate(plans or [])
            if gate is not None:
                return gate
            return console.run_sequence_multi(
                _cfg(), plans or [], barriers or [],
                timeout_s=timeout_s, width=width, height=height)

        return _run_console_tool(
            "hyperv_console_sequence_multi", "", "console_input", _body)

    @mcp.tool()
    def hyperv_console_heartbeat(
        vm_name: str = "", key: str = "shift", interval_s: float = 5.0,
        enable: bool = True, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Enable or disable the per-VM benign-key heartbeat (issue #133).

        WHILE enabled and the bound console lease is live, the configured
        single benign key is sent at the configured interval; every beat
        revalidates the lease and dispatches with it presented, and the
        heartbeat stops the moment the lease ends (release or expiry) — never
        an orphaned typing stream. When lease_id is omitted the caller's
        UNIQUE live console lease on the VM is discovered and bound (0 or
        more-than-1 matches refuse as invalid); an explicit lease_id +
        fencing_token is reauthorized at enable. Raw scancode payloads are
        refused: only single key names the press_key table recognizes.
        Self-gated (_SELF_GATED_TOOLS): the body performs the full lease
        decision while the tool keeps its console TOOL_SCOPES entry for
        vm_lock call-row scoping. Policy: console_input.

        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            key: Single benign key name from the press_key table (default shift)
            interval_s: Seconds between beats (0.05..3600; default 5)
            enable: True to (re)arm the heartbeat, False to stop it
            lease_id: Optional lease citation - the body authorizes/discovery-binds
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, vm_name, enabled, key?, interval_s?, lease_id?, sent?}
        """
        cfg = _cfg()
        agent = auditlog.current_agent_id()
        bound_id = str(lease_id or "")
        bound_token = int(fencing_token or 0)
        if enable and not bound_id:
            # discovery-bind the caller's single live console lease (PC2-2);
            # list_leases is owner-UNFILTERED by design (leases.py:452-470),
            # so the holder_agent comparison here IS the owner check (PC3-6).
            try:
                rows = [
                    r for r in leases.list_leases(cfg, vm_id=str(vm_id or ""))
                    if r.scope == "console" and r.holder_agent == agent
                    and (
                        (vm_id and str(r.vm_id or "").strip().casefold()
                         == vm_id.strip().casefold())
                        or (vm_name and str(r.vm_name or "").strip().lower()
                            == vm_name.strip().lower())
                    )
                ]
            except Exception:  # noqa: BLE001 — discovery failure is "no lease"
                rows = []
            if len(rows) != 1:
                return cast(dict, errors.failure_result(errors.enrich_failure({
                    "ok": False,
                    "error": (
                        "heartbeat requires exactly one live console lease on "
                        f"the VM (found {len(rows)}); acquire one with "
                        "hyperv_lease_acquire or cite it via lease_id + "
                        "fencing_token"),
                    "error_class": "invalid"})))
            bound_id = rows[0].lease_id
            bound_token = int(rows[0].fencing_token)
        if not enable:
            # Require the caller's owning lease on disable too (self-gated
            # tools skip the generic lease gate on every path).
            dis_id = str(lease_id or "")
            if not dis_id:
                own = [
                    r for r in leases.list_leases(cfg, vm_id=str(vm_id or ""))
                    if r.scope == "console" and r.holder_agent == agent
                    and (
                        (vm_id and str(r.vm_id or "").strip().casefold()
                         == vm_id.strip().casefold())
                        or (vm_name and str(r.vm_name or "").strip().lower()
                            == vm_name.strip().lower())
                    )
                ]
                if len(own) == 1:
                    dis_id = own[0].lease_id
            return _run_console_tool(
                "hyperv_console_heartbeat", vm_name, "console_input",
                console.heartbeat_disable, cfg, vm_name=vm_name, vm_id=vm_id,
                agent=agent, lease_id=dis_id)
        return _run_console_tool(
            "hyperv_console_heartbeat", vm_name, "console_input",
            console.heartbeat_enable, cfg, vm_name=vm_name, vm_id=vm_id,
            key=key, interval_s=interval_s, lease_id=bound_id,
            fencing_token=bound_token, agent=agent)

    @mcp.tool()
    def hyperv_evidence_run_start(
        run_dir: str = "", vms: list[str] | None = None, video: bool = False,
    ) -> dict:
        """Open an evidence run (issue #131).

        While a run is open, EVERY mutating tool call (the lease-scoped tools
        in TOOL_SCOPES — the default mutating map — plus the tools in
        OPTIONAL_TOOL_SCOPES, which exist only when the operator configured
        them) on a VM covered by
        `vms` appends one JSONL journal line under run_dir: the call, its
        sanitized arguments (typed text recorded as its LENGTH, never the
        text; credentials never serialized), its raw result (secrets scrubbed),
        the frames captured immediately before and after it (saved under
        run_dir/frames with their pixel-only frame hashes), and timestamps.
        hyperv_evidence_run_stop writes a SHA-256 manifest over every regular,
        non-link file in the directory except the manifest itself and the
        verifier's reserved temp namespace (disclosed in the close result,
        never deleted) (and, with video=true and ffmpeg available, assembles
        the frames into an MP4 with per-step action markers first, so the
        manifest covers the video too). The manifest is sealed only after an
        independent verifier re-derives every digest and event fact, and the
        accepted reference is committed outside the run directory. With no
        open run the whole journal surface is a no-op: tool behavior is
        byte-identical to before.

        run_dir is gated by host_write policy; the journal only ever writes
        inside it, while the independent verifier store lives outside it (under
        the durable state database's directory). A run_dir that already holds
        ANY entry (an interrupted run's journal, frames, markers, manifest or
        video) is refused before anything is created: reuse would let a new
        manifest certify an old run's artifacts.

        Args:
            run_dir: Host directory for the run (must be under host_write_roots)
            vms: VM names/guids this run covers; empty covers every VM
            video: Assemble an MP4 from the frames at stop when ffmpeg exists
        Returns: {ok, run_id, run_dir, video} or {ok: false, error, error_class}
        """
        with _audit("hyperv_evidence_run_start", "", "evidence") as op:
            result = evidencejournal.start_run(run_dir, list(vms or []),
                                               video=video)
            op.ok = bool(result.get("ok", False))
            if not op.ok:
                enriched = errors.enrich_failure(result)
                op.error_class = enriched["error_class"]
                return cast(dict, errors.failure_result(enriched))
            return result

    @mcp.tool()
    def hyperv_evidence_run_stop(run_id: str = "") -> dict:
        """Close an evidence run (issue #131).

        Drains in-flight journaled calls (bounded), optionally assembles the
        MP4, then independently verifies the bundle and publishes manifest.json
        atomically; its SHA-256 entries match every regular, non-link file in
        the run directory except the manifest itself and the verifier's
        reserved temp namespace (disclosed in the result, never deleted), and
        its digest is committed outside it
        - reviewers can prove a cited receipt was not edited after the run. The
        run_id belongs to the agent
        that opened it (a foreign run_id answers unknown, mirroring the
        job/relay ownership rule). A second close returns the same final
        result; a close that cannot verify stays retryable against the same
        admission set. Admission stays closed permanently once a close begins;
        a bounded drain timeout answers `journal_drain_timeout` and a later
        retry finishes the close after the bound calls settle.

        Args:
            run_id: The id returned by hyperv_evidence_run_start
        Returns: {ok, verified, run_id, manifest, manifest_path,
            manifest_digest, policy_version, seal_generation, files, video?} or
            {ok: false, error, error_class} - `evidence_incomplete` when the
            bundle cannot be certified, `finalize_in_progress` when another
            finalizer owns the close.
        """
        with _audit("hyperv_evidence_run_stop", "", "evidence") as op:
            result = evidencejournal.stop_run(run_id)
            op.ok = bool(result.get("ok", False))
            if not op.ok:
                enriched = errors.enrich_failure(result)
                op.error_class = enriched["error_class"]
                return cast(dict, errors.failure_result(enriched))
            return result

    @mcp.tool()
    def hyperv_console_screenshot(
        vm_name: str = "", width: int = 1024, height: int = 0, save_path: str = "",
        vm_id: str = "", format: str = "", quality: int | None = None,
        scale: float | None = None, crop: list[int] | None = None,
        if_changed_from: str = "",
    ) -> CallToolResult:
        """Capture the VM console via Hyper-V WMI (works from firmware through
        WinPE; independent of VMConnect, host foreground, guest login/network).
        Returns MCP image content plus a metadata text block:
        vm_id, dimensions, frame_hash, head resolution and scale note,
        content_rect (the non-letterbox pixels, when the head is known),
        fallback_used, capture method, and timing — the per-call cost
        breakdown (lock_wait_ms, ps_ms, ps_spawns, total_ms; the guest-marker
        trio ps_startup_ms/psdirect_session_ms/guest_ms stays null on console
        tools, whose scripts emit no marker). Fallback chain: requested → head
        native → 640x480 → 320x240. A corrupt/short payload is a structured
        error, never a successful image.

        Args:
            vm_name:  VM name (must match allowed_vm_patterns)
            vm_id:    Optional VM GUID; exactly one of vm_name/vm_id must be given
            width:    requested snapshot width (160..4096)
            height:   requested snapshot height (160..4096), or 0 (the default)
                      to capture at the head's aspect for the width (issue #125;
                      e.g. width=1024 at a 1920x1080 head captures 1024x576,
                      which is band-free)
            save_path: optional host path to also save the image (host_write policy);
                      the bytes written are exactly the bytes returned
            format:   png (default), jpeg/jpg, or webp; an unsupported format is
                      refused as an invalid-input error, never silently ignored
            quality:  1..100; applies to jpeg/webp only. An out-of-range value is
                      refused whatever the format, including png — png has no
                      quality axis, so an in-range value there is accepted and
                      has no effect (it is echoed in the metadata as `quality`)
            scale:    downscale factor in (0, 1] applied after crop; 1.0 is a
                      no-op and leaves the frame byte-identical
            crop:     [left, top, right, bottom] in captured-frame pixels
            if_changed_from: a frame_hash from a previous capture, as 64 lowercase
                      hex characters; when it equals the current capture's hash
                      the tool returns metadata only (no image) and skips decode,
                      encode and the file write — but still applies the save_path
                      policy check, so an out-of-roots path is denied on both paths

        Returns: [ImageContent, TextContent(json metadata)] — the metadata alone
        when if_changed_from matches (unchanged: true).
        See also: for controls the console cannot address by name, prefer the
        element-level UI Automation tools hyperv_ui_find and hyperv_ui_invoke
        (with hyperv_ui_snapshot and hyperv_ui_act for reads and composite
        actions); the gui-testing-playbook prompt carries the path-selection
        order.
        """
        try:
            with _audit("hyperv_console_screenshot", vm_name, "read") as op:
                img, meta = console.screenshot(
                    _cfg(), vm_name, width, height, save_path, vm_id=vm_id,
                    fmt=format, quality=quality, scale=scale, crop=crop,
                    if_changed_from=if_changed_from,
                )
                # PRR-004: by-id adoption from the console module's metadata.
                if not vm_name and meta.get("vm_name"):
                    op.vm_name = str(meta["vm_name"])
                # issue #133 AC1 (PC3-5): the metadata text block of this
                # image-returning console result carries input_idle_s too —
                # the key joins the JSON meta, never the image bytes.
                idle = console.input_idle_s(
                    vm_name or str(meta.get("vm_name") or ""),
                    str(meta.get("vm_id") or vm_id or ""))
                if idle is not None:
                    meta = dict(meta)
                    meta["input_idle_s"] = idle
                # ImageContent is a pydantic model; the raw SDK Image
                # wrapper is not and breaks serialization across the mcp
                # versions in the CI matrix. The frame's single encoding
                # is reused instead of encoding the image a second time.
                if img is None:
                    return errors.success_result([meta])
                return errors.success_result(
                    [Image(data=img.encoded, format=img.pil_format).to_image_content(), meta]
                )
        except UrlElicitationRequiredError:
            raise
        except Exception as exc:
            return errors.failure_result(errors.envelope(exc))

    @mcp.tool()
    def hyperv_console_get_display_info(vm_name: str = "", vm_id: str = "") -> dict:
        """Display head resolution, keyboard/mouse device presence and state,
        and guest-channel readiness (console works in firmware/WinPE;
        PowerShell Direct needs a running supported guest OS).

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
        Returns: {ok, enabled_state, head_horizontal, head_vertical,
                  keyboard_present, keyboard_enabled, mouse_present,
                  mouse_enabled, boot_epoch, guest_channel, guest_channel_note,
                  vm_id}
        """
        return _run_console_tool(
            "hyperv_console_get_display_info", vm_name, "read",
            console.get_display_info, _cfg(), vm_name, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_console_type_text(
        vm_name: str = "", text: str = "", vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
        secret_ref: str = "",
    ) -> dict:
        """Type ASCII text into the VM console via Msvm_Keyboard.TypeText
        (works pre-login, in WinPE). Text rides the stdin channel — it never
        appears in process argv, the PowerShell script, or error records.
        Chunks over 512 chars with pacing. For non-ASCII input use
        hyperv_console_type_scancodes. Policy: console_input category.

        With secret_ref (env:NAME or an allowlisted file:PATH, resolved
        host-side), the resolved value is typed and only its length is
        reported; secret_ref and text are mutually exclusive.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            text: Text to type into the guest console
            secret_ref: env:NAME or allowlisted file:PATH resolved host-side; the value is typed, only its length is reported (mutually exclusive with text)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, chunks, chars} (+ secret_typed when secret_ref) or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        See also: for controls the console cannot address by name, prefer the
        element-level UI Automation tools hyperv_ui_find and hyperv_ui_invoke
        (with hyperv_ui_snapshot and hyperv_ui_act for reads and composite
        actions); the gui-testing-playbook prompt carries the path-selection
        order.
        """
        return _run_console_tool(
            "hyperv_console_type_text", vm_name, "console_input",
            console.type_text, _cfg(), vm_name, text, vm_id=vm_id,
            secret_ref=secret_ref,
        )

    @mcp.tool()
    def hyperv_console_lock_state(
        vm_name: str = "", vm_id: str = "",
    ) -> dict:
        """Report the console lock state from the guest's process table
        (issue #130): locked when LogonUI.exe is running in the guest's
        session, unlocked when absent, unknown when the process-table leg
        fails. Evidence names what the verdict came from. Read-only (no
        destructive category and no lease — like screenshot/get_display_info);
        needs guest credentials and a running supported guest OS.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
        Returns: {ok, state: locked|unlocked|unknown, evidence, vm_name} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        """
        return _run_console_tool(
            "hyperv_console_lock_state", vm_name, "read",
            console.lock_state, _cfg(), vm_name, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_console_unlock(
        vm_name: str = "", secret_ref: str = "", vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """One-attempt console unlock (issue #130). Refuses with not_locked
        (no input sent) when the console is already unlocked or the state is
        unknown; otherwise sends one wake press (Escape), types the resolved
        secret, submits with Enter, and verifies through the lock state AND a
        frame change. One attempt per call; a still-locked result is
        unlock_failed with no retry (repeated wrong attempts lock the guest
        account out). The password field is not explicitly focused — the
        wake press plus the guest's default focus must land the caret
        there (explicit focus needs the UIA helper, #136/#129). Policy:
        console_input category.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            secret_ref: env:NAME or allowlisted file:PATH resolved host-side; required
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, state: unlocked, attempts: 1, evidence, vm_name} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        """
        return _run_console_tool(
            "hyperv_console_unlock", vm_name, "console_input",
            console.unlock, _cfg(), vm_name, vm_id=vm_id,
            secret_ref=secret_ref,
        )

    @mcp.tool()
    def hyperv_console_press_key(
        vm_name: str = "", key: str = "", modifiers: list[str] | None = None,
        vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        r"""Press a named key (scan-code make/break pair) with optional
        modifiers (ctrl/alt/shift incl. right- variants, win/leftwin/
        rightwin — held while key is tapped). Supported keys: enter, escape
        (esc), tab, backspace, space, capslock, up/down/left/right, delete,
        home, end, pageup, pagedown, insert, f1-f12, a-z, 0-9, punctuation
        (minus, equals, leftbracket, rightbracket, semicolon, apostrophe,
        grave, backslash, comma, period, slash — single-character aliases
        - = [ ] \ ; ' ` , . / map to the same bytes), numpad (num0-num9,
        numdecimal, nummultiply, numsubtract, numadd, numlock, numdivide,
        numenter), and the GUI/Application keys win (alias leftwin),
        rightwin, menu (alias apps) — modifier-named keys are also valid
        bare presses (press_key(key="win") taps Win alone). Follow the press
        with hyperv_console_wait_frame_stable instead of a fixed sleep so the
        UI transition is allowed to finish. Policy:
        console_input.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            key: A key name to press
            modifiers: Modifier key names held while the key is tapped
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, scancodes_sent, chunks} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        """
        return _run_console_tool(
            "hyperv_console_press_key", vm_name, "console_input",
            console.press_key, _cfg(), vm_name, key, modifiers, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_console_key_combo(
        vm_name: str = "", keys: list[str] | None = None, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Send a key combination: modifier makes first, keys in order,
        modifier breaks last (e.g. ["ctrl", "alt", "delete"], ["win", "r"]).
        Modifiers: ctrl/alt/shift (incl. right- variants) and win/leftwin/
        rightwin; every other accepted key name is a tapped key.

        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            keys: Key combination as an ordered name list (modifiers make/break)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Policy: console_input.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given

        Returns: {ok, scancodes_sent, chunks} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        """
        return _run_console_tool(
            "hyperv_console_key_combo", vm_name, "console_input",
            console.key_combo, _cfg(), vm_name, keys, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_console_type_scancodes(
        vm_name: str = "", scancodes: list[int] | None = None, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Send raw PS/2 scan codes (0..255 ints, make/break pairs included)
        via Msvm_Keyboard.TypeScancodes; chunked at 64 codes with pacing.

        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            scancodes: PS/2 scan-code sequence (make/break pairs included)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Policy: console_input.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given

        Returns: {ok, scancodes_sent, chunks} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        """
        return _run_console_tool(
            "hyperv_console_type_scancodes", vm_name, "console_input",
            console.type_scancodes, _cfg(), vm_name, scancodes, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_console_mouse_move(
        vm_name: str = "", x: int | None = None, y: int | None = None,
        frame_width: int = 0, frame_height: int = 0, vm_id: str = "",
        frame_hash: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Position the synthetic mouse. Coordinates are in the space of the
        image you observed; give frame_width/frame_height (the snapshot
        dimensions) to scale them to display-head space. Without frame dims
        the head resolution must be available, else the tool errors rather
        than clicking blind. x and y are REQUIRED — omission is an invalid
        call (it never means (0,0); call hyperv_console_click with no
        coordinates for a click at the current position). Policy: console_input.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: VM name (must match allowed_vm_patterns)
            x: Click X in the coordinate space of the observed frame (optional)
            y: Click Y in the coordinate space of the observed frame (optional)
            frame_width: Frame width the coordinates were observed at (scales them)
            frame_height: Frame height the coordinates were observed at (scales them)
            frame_hash: Optional frame_hash of the capture the coordinates were
                        observed on (issue #125): resolves against the server's
                        capture registry, refuses when the capture was taken at a
                        different head resolution ("stale frame"), maps through the
                        capture's content_rect (a point inside a letterbox band is
                        refused), and refuses shaped (cropped/scaled) captures.
                        When frame_width/frame_height are omitted they default
                        from the cited record's frame_size (a record without one
                        refuses naming the requirement)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, operation, vm_name, head_x, head_y} or the failure
        envelope {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
        """
        return _run_console_tool(
            "hyperv_console_mouse_move", vm_name, "console_input",
            console.mouse_move, _cfg(), vm_name, x, y, frame_width, frame_height,
            vm_id=vm_id, frame_hash=frame_hash,
        )

    @mcp.tool()
    def hyperv_console_click(
        vm_name: str = "", x: int | None = None, y: int | None = None,
        frame_width: int = 0, frame_height: int = 0, button: int = 1,
        vm_id: str = "", frame_hash: str = "",
        commit_guard: bool = False, verified_frame_hash: str = "",
        verified_state_receipt: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Click at frame-space coordinates (optional; positions first when
        both x/y are given — (0,0) is a real coordinate and moves the pointer
        to the frame origin — else clicks at the current position when both
        are omitted; exactly one raises an error). Coordinates are in the
        space of the image you observed; frame_width/frame_height (the
        snapshot dimensions) only scale them — the display head resolution
        must be resolvable either way, else the tool errors rather than
        clicking blind, and absolute positioning needs the synthetic mouse
        (PS/2-fallback guests support only click-at-current-position, i.e.
        omitting x/y). button: 1=left, 2=right. Verify placement with a
        screenshot between steps — never assume focus from a prior frame —
        and follow the click with hyperv_console_wait_frame_stable instead of
        a fixed sleep so the UI transition is allowed to finish.

        Args:
            vm_name: VM name (must match allowed_vm_patterns)
            x: Click X in the coordinate space of the observed frame (optional)
            y: Click Y in the coordinate space of the observed frame (optional)
            frame_width: Frame width the coordinates were observed at (scales them)
            frame_height: Frame height the coordinates were observed at (scales them)
            button: Button number (1=left, 2=right)
            frame_hash: Optional frame_hash of the capture the coordinates were
                        observed on (issue #125): resolves against the server's
                        capture registry, refuses when the capture was taken at a
                        different head resolution ("stale frame"), maps through the
                        capture's content_rect (a point inside a letterbox band is
                        refused), and refuses shaped (cropped/scaled) captures.
                        When frame_width/frame_height are omitted they default
                        from the cited record's frame_size (a record without one
                        refuses naming the requirement)
            commit_guard: Opt-in commit guard (issue #126): the click verifies a
                        cited FRESH capture before committing — no console input
                        to THAT VM dispatched through this server process since
                        the capture (a per-VM ledger, still per-process across
                        processes), and the live frame hash at the cited pixel
                        domain still matches (the domain defaults from the cited
                        record's frame_size like frame_hash above). Requires x/y
                        coordinates — a click-at-current-position has no point to
                        verify and is refused. Refusals are structured errors and
                        send no mouse input; an allowed guard is audited
            verified_frame_hash: The commit guard's verification: the frame_hash
                        of a capture taken AFTER the most recent input (e.g. the
                        selection screenshot), required when commit_guard is true
            verified_state_receipt: The commit guard's SECOND verification
                        channel (issue #140): a state_receipt id minted by a
                        UIA read tool (hyperv_ui_inspect/find/wait_for/
                        session_state) AFTER the most recent input — cite it
                        INSTEAD of (mutually exclusive with)
                        verified_frame_hash when the selection was verified
                        by an accessibility read rather than a pixel capture.
                        The receipt verifies by the per-VM input ledger only
                        (per-server-process; no live-frame re-check leg, and
                        no frame_width/frame_height pixel-domain requirement).
                        Unknown/evicted citations refuse as unverified with
                        no mouse input; an allowed guard is audited
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Policy: console_input.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given

        Returns: {ok, operation, head_x?, head_y?} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        See also: for controls the console cannot address by name, prefer the
        element-level UI Automation tools hyperv_ui_find and hyperv_ui_invoke
        (with hyperv_ui_snapshot and hyperv_ui_act for reads and composite
        actions); the gui-testing-playbook prompt carries the path-selection
        order.
        """
        return _run_console_tool(
            "hyperv_console_click", vm_name, "console_input",
            console.click, _cfg(), vm_name, x, y, frame_width, frame_height, button,
            vm_id=vm_id, frame_hash=frame_hash,
            commit_guard=commit_guard, verified_frame_hash=verified_frame_hash,
            verified_state_receipt=verified_state_receipt,
        )

    @mcp.tool()
    def hyperv_console_button(
        vm_name: str = "", button: int = 1, is_down: bool = False, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Hold or release a mouse button (raw SetButtonState; for drag
        gestures). Policy: console_input.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            button: Button number (1=left, 2=right)
            is_down: True presses the button, False releases it
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, operation} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        """
        return _run_console_tool(
            "hyperv_console_button", vm_name, "console_input",
            console.mouse_button, _cfg(), vm_name, button, is_down, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_console_scroll(
        vm_name: str = "", delta: int = 0, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Scroll the console wheel by delta (positive = down).

        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            delta: Wheel delta (positive = down)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Policy: console_input.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given

        Returns: {ok, operation} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy)
        """
        return _run_console_tool(
            "hyperv_console_scroll", vm_name, "console_input",
            console.scroll, _cfg(), vm_name, delta, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_console_wait_frame_change(
        vm_name: str = "", baseline_hash: str = "", width: int = 640, height: int = 480,
        timeout_s: int = 60, interval_s: int = 2, vm_id: str = "",
    ) -> CallToolResult:
        """Poll the console until the frame changes (or the deadline passes).
        Bounded: polls = ceil(timeout_s/interval_s), deadline enforced
        host-side. Returns [ImageContent(image/png), TextContent(json)] when
        changed — {stop_reason: changed|deadline, polls, elapsed_ms,
        frame_hash, width, height} in the text block — or a deadline dict
        with no image. Never invents text for what is on screen: interpret
        the returned image visually.

        Args:
            vm_name:        VM name (must match allowed_vm_patterns)
            vm_id:          Optional VM GUID; exactly one of vm_name/vm_id must be given
            baseline_hash:  frame_hash from a previous capture ("" compares
                            against nothing — first poll's frame is baseline)
            width: Requested snapshot width in pixels (160..4096)
            height: Requested snapshot height in pixels (160..4096)
            timeout_s: Overall deadline in seconds
            interval_s: Poll interval in seconds
        """
        try:
            with _audit("hyperv_console_wait_frame_change", vm_name, "read") as op:
                out = console.wait_frame_change(
                    _cfg(), vm_name, baseline_hash, width, height, timeout_s,
                    interval_s, vm_id=vm_id
                )
                meta = {k: v for k, v in out.items() if k != "image"}
                # PRR-004: by-id adoption from the console module's metadata.
                if not vm_name and meta.get("vm_name"):
                    op.vm_name = str(meta["vm_name"])
                if "image" in out:
                    return errors.success_result(
                        [Image(data=out["image"].png, format="png").to_image_content(), meta]
                    )
                return errors.success_result([meta])
        except UrlElicitationRequiredError:
            raise
        except Exception as exc:
            return errors.failure_result(errors.envelope(exc))

    @mcp.tool()
    def hyperv_console_wait_frame_stable(
        vm_name: str = "", stable_ms: int = 1500, timeout_s: int = 30,
        interval_ms: int = 250, width: int = 640, height: int = 480,
        baseline_hash: str = "", vm_id: str = "",
    ) -> CallToolResult:
        """Poll the console until the frame has been unchanged for stable_ms
        (the settle wait: the animation finished, the dialog painted). Bounded:
        polls = ceil(timeout_s*1000/interval_ms), deadline enforced host-side,
        interval_ms floor 100. With baseline_hash the quiet window starts only
        at the first frame that DIFFERS from it — "my input did nothing" is
        then stop_reason=unchanged, not stable. Returns [ImageContent,
        meta_text] when settled — {stop_reason: stable|unchanged|deadline,
        stable, polls, elapsed_ms, frame_hash, stable_ms_measured, width,
        height, hash_domain} — or a meta-only dict with stable=false otherwise.
        The returned frame_hash chains into baseline_hash and carries
        hash_domain (refuse a baseline recorded in a different domain, as with
        wait_frame_change). A quiet window longer than
        (polls - 1) * interval_ms cannot be observed within the poll cap and
        honestly reports deadline. Never invents screen text: interpret the
        returned image visually. Follow every click or key press with this
        instead of a fixed sleep.

        Args:
            vm_name:        VM name (must match allowed_vm_patterns)
            vm_id:          Optional VM GUID; exactly one of vm_name/vm_id must be given
            stable_ms:      Required quiet window (>= 1 and < timeout_s*1000)
            timeout_s:      Overall deadline (>= 1); the host-side child bound is timeout_s + 15
            baseline_hash:  frame_hash from before the input ("" settles on the
                            current screen — first poll starts the quiet window)
            interval_ms: Poll interval in milliseconds
            width: Requested snapshot width in pixels (160..4096)
            height: Requested snapshot height in pixels (160..4096)
        """
        try:
            with _audit("hyperv_console_wait_frame_stable", vm_name, "read") as op:
                out = console.wait_frame_stable(
                    _cfg(), vm_name, stable_ms, timeout_s, interval_ms,
                    width, height, baseline_hash, vm_id=vm_id,
                )
                meta = {k: v for k, v in out.items() if k != "image"}
                # PRR-004: by-id adoption from the console module's metadata.
                if not vm_name and meta.get("vm_name"):
                    op.vm_name = str(meta["vm_name"])
                if "image" in out:
                    return errors.success_result(
                        [Image(data=out["image"].png, format="png").to_image_content(), meta]
                    )
                return errors.success_result([meta])
        except UrlElicitationRequiredError:
            raise
        except Exception as exc:
            return errors.failure_result(errors.envelope(exc))

    @mcp.tool()
    def hyperv_console_capture_sequence(
        vm_name: str = "", count: int = 3, interval_s: int = 2,
        width: int = 640, height: int = 480, vm_id: str = "",
    ) -> CallToolResult:
        """Capture a bounded sequence of console frames with per-frame hashes
        and changed-byte counts vs the previous frame (transition evidence,
        not progress inference). Returns [first Image, last Image, meta_text]
        (a single Image when count==1) where meta carries frames[] (index,
        vm_id — the GUID that frame actually captured, null when its process
        emitted no identity; a sequence spanning two identities aborts with a
        structured error), frame_hash, changed_bytes_vs_previous,
        captured_at), elapsed_ms, dimensions.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            count: Number of console frames to capture
            interval_s: Poll interval in seconds
            width: Requested snapshot width in pixels (160..4096)
            height: Requested snapshot height in pixels (160..4096)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given"""
        try:
            with _audit("hyperv_console_capture_sequence", vm_name, "read") as op:
                out = console.capture_sequence(
                    _cfg(), vm_name, count, interval_s, width, height, vm_id=vm_id
                )
                meta = {k: v for k, v in out.items() if k != "images"}
                # PRR-004: by-id adoption from the console module's metadata.
                if not vm_name and meta.get("vm_name"):
                    op.vm_name = str(meta["vm_name"])
                parts: list = []
                for frame in out["images"]:
                    parts.append(
                        Image(data=frame.png, format="png").to_image_content()
                    )
                parts.append(meta)
                return errors.success_result(parts)
        except UrlElicitationRequiredError:
            raise
        except Exception as exc:
            return errors.failure_result(errors.envelope(exc))

    @mcp.tool()
    def hyperv_console_sequence(
        steps: list[dict], vm_name: str = "", vm_id: str = "",
        expect_frame_hash: str = "", expect_boot_epoch: int | None = None,
        timeout_s: int = 60, request_key: str = "",
        width: int = 640, height: int = 480,
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Run a batched console action sequence as ONE plan under ONE
        per-VM lock: host-side validation of every step before anything
        spawns, one PowerShell process after GUID resolution, preconditions
        evaluated inside the locked region before the first input, per-step
        results with stop-on-failure (later steps reported skipped, never
        dropped). Step grammar (mirrors the single-step tools):
        {"action": "press_key", "key", "modifiers"?},
        {"action": "key_combo", "keys"},
        {"action": "type_text", "text"} (ASCII; rides stdin base64, never the
        script), {"action": "type_scancodes", "scancodes"},
        {"action": "mouse_move", "x", "y", "frame_width"?, "frame_height"?},
        {"action": "click", "x"?, "y"?, "frame_width"?, "frame_height"?,
        "button"?, "commit_guard"?, "verified_frame_hash"?} (x/y are required when commit_guard=true; a guarded click
        step — commit_guard=true — must be the FIRST step (plan index 0; a preceding wait step is also refused), must carry
        frame_width/frame_height equal to the sequence's width/height, and
        requires expect_frame_hash equal to its verified_frame_hash; the
        sequence's precondition capture IS the guard's live-frame
        verification; a step carrying verified_state_receipt is a
        step-indexed refusal — the sequence guard stays frame-hash-only
        because its precondition model compares expect_frame_hash to the
        cited hash, which a state-read receipt has no hash to feed; use
        hyperv_console_click for the receipt channel), {"action": "mouse_button", "button", "is_down"},
        {"action": "scroll", "delta"}, {"action": "wait_frame_stable",
        "stable_ms", "timeout_s"?, "interval_ms"?, "baseline_hash"?} (in-sequence
        wait steps accept interval_ms >= 1; the call timeout_s bounds the whole
        plan, so the standalone tool's >= 100 floor does not apply). Bounded:
        at most 50 steps, every wait budget capped by timeout_s, summed wait
        budgets must fit timeout_s, the PowerShell child deadline at
        timeout_s + 15. expect_frame_hash (the
        pixel-only frame_hash captured at the same width/height) and
        expect_boot_epoch (get_display_info's boot_epoch, ±5 s tolerance) are
        checked AFTER admission and BEFORE any input; a mismatch returns
        {ok: false, error_class: "precondition", steps: []} with the actual
        value and sends nothing. With request_key, an uncertain post-dispatch
        outcome (timed-out leg) records UNKNOWN once and a retry with the
        same key returns the recorded result instead of re-driving the guest
        (no automatic replay). request_key is a caller-managed namespace — keys
        are not validated against VM or plan, and the replay lookup happens
        before addressing/policy checks, so keep keys unique per plan. The
        UNKNOWN record and deadline enforcement are PowerShell-transport
        behaviors; the WMI transport carries no per-call timeout. One audit
        record replaces N single-step calls.
        A plan whose composed command line cannot fit under the Windows
        spawn limit is refused fail-closed before the sequence command
        spawns — a by-id plan may already have spent one resolver spawn
        (ConsoleError naming the composed command-line length and the
        32766-char budget; reduce steps or per-step payload).
        Policy: console_input category; no confirm parameter.

        Args:
            steps:             1..50 step dicts (grammar above); invalid steps
                               raise ValueError naming the step index before
                               any PowerShell runs
            vm_name:           VM name (must match allowed_vm_patterns)
            vm_id:             Optional VM GUID; exactly one of vm_name/vm_id must be given
            expect_frame_hash: "" or 64-char hex sha256 captured at width x height
            expect_boot_epoch: integer from hyperv_console_get_display_info, or None
            timeout_s:         Overall deadline (>= 1); child bound is timeout_s + 15
            request_key:       Optional correlation key for the UNKNOWN
                               no-replay contract
            width:             Capture geometry shared by preconditions and wait steps
            height:            Capture geometry shared by preconditions and wait steps
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        """
        return _run_console_tool(
            "hyperv_console_sequence", vm_name, "console_input",
            console.run_sequence, _cfg(), vm_name, steps, vm_id=vm_id,
            expect_frame_hash=expect_frame_hash,
            expect_boot_epoch=expect_boot_epoch, timeout_s=timeout_s,
            request_key=request_key, width=width, height=height,
        )

    @mcp.tool()
    def hyperv_wait_vm_state(
        vm_name: str = "", states: list[str] | None = None, timeout_s: int = 300,
        vm_id: str = "",
        detach: bool = False, idempotency_key: str = "",
    ) -> dict:
        """Wait (bounded) until the VM reaches one of the requested states.
        states must be from: Off, Running, Saved, Paused, Starting, Stopping,
        Resuming, Pausing. Reports guest-channel readiness for handoff:
        console input works from firmware/WinPE; when the final state is
        Running the Heartbeat integration service is queried (issue #32) and
        guest_channel is derived from it — os_heartbeat_ok means an OS booted
        and is responding, never that PowerShell Direct credentials work.
        Poll hyperv_deployment_status for the full credential-free picture.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            states: States to wait for (Off/Running/Saved/Paused/Starting/Stopping/Resuming/Pausing)
            timeout_s: Overall deadline in seconds
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            detach: Detach: report the accepted operation and finish in background
            idempotency_key: Optional caller-managed key for idempotent retries
        Returns: {ok, final_state, guest_channel[, heartbeat]} — {ok: false,
        error_class: "transport"} carrying the last observed state if the
        deadline expires first. Non-Running finals run no heartbeat query.
        """

        def _wait() -> dict:
            if not states:
                raise ValueError("states list is required")
            for s in states:
                if s not in lifecycle.VALID_STATES:
                    raise ValueError(
                        f"invalid state {s!r}; must be one of {lifecycle.VALID_STATES} "
                        "(strict validation: no shell metacharacters possible)"
                    )
            # The ref-returning variant resolves the identity ONCE so the
            # optional heartbeat leg reuses it (issue #32): resolve + wait,
            # plus exactly one heartbeat process on a Running final.
            final, ref = lifecycle.wait_for_vm_state_ref(
                _cfg(), vm_name, list(states), timeout_s, vm_id=vm_id
            )
            if final != "Running":
                return {"ok": True, "final_state": final,
                        "guest_channel": "no_guest_signal"}
            # M2 (PR #112 review): a transient heartbeat-leg failure must not
            # void an ACCOMPLISHED wait — fall back to the unknown-signal
            # shape instead of losing final_state to a transport envelope.
            try:
                heartbeat = readiness.heartbeat_status(_cfg(), ref)
            except Exception:
                heartbeat = ""
            channel = "os_heartbeat_ok" if heartbeat == "OK" else "no_guest_signal"
            return {"ok": True, "final_state": final, "heartbeat": heartbeat,
                    "guest_channel": channel}

        return _run_guest_tool("hyperv_wait_vm_state", vm_name, "read", _wait)

    # ---- VM / media preparation (deployment testing) ---------------------

    @mcp.tool()
    def hyperv_vm_create(
        name: str, vhd_path: str, memory_mb: int = 2048, cpu_count: int = 1,
        generation: int = 2, vhd_size_gb: int = 64, switch_name: str = "",
        confirm: bool = False,
        lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
    ) -> dict:
        """Create a disposable VM with a fresh VHDX (New-VHD + New-VM). The
        new name must match allowed_vm_patterns so it stays policy-scoped.

        Args:
            name: New VM name (must match allowed_vm_patterns)
            vhd_path: Path for the new VHDX (policy-checked against host_write_roots)
            memory_mb: Startup memory in MB
            cpu_count: Virtual processor count
            generation: VM generation (1 or 2)
            vhd_size_gb: VHDX size in GB
            switch_name: Virtual switch name to connect the adapter to
            confirm: Must be true (the tool's destructive category + require_confirm)
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
            detach: Detach: report the accepted operation and finish in background
            idempotency_key: Optional caller-managed key for idempotent retries
        Policy: vm_provision category + confirm=true.

        Returns: {ok, id, name, state, generation} or the failure envelope
        {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
        """
        return _run_guest_tool(
            "hyperv_vm_create", name, "vm_provision",
            media.vm_create, _cfg(), name,
            memory_mb=memory_mb, cpu_count=cpu_count, generation=generation,
            vhd_path=vhd_path, vhd_size_gb=vhd_size_gb, switch_name=switch_name,
            confirm=confirm,
        )

    @mcp.tool()
    def hyperv_vm_clone(
        name: str, parent_vhd_path: str, vhd_path: str,
        memory_mb: int = 2048, cpu_count: int = 1, generation: int = 2,
        switch_name: str = "", confirm: bool = False,
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Create a disposable VM on a differencing disk over a read-only
        golden image (New-VHD -Differencing + New-VM; issue #31). A writable
        parent is locked read-only first, a parent attached to any VM is
        refused, and a failed New-VM cleans up the staged child.

        Args:
            name: New VM name (must match allowed_vm_patterns)
            parent_vhd_path: Read-only golden parent VHDX path (host_read_roots)
            vhd_path: Path for the new VHDX (policy-checked against host_write_roots)
            memory_mb: Startup memory in MB
            cpu_count: Virtual processor count
            generation: VM generation (1 or 2)
            switch_name: Virtual switch name to connect the adapter to
            confirm: Must be true (the tool's destructive category + require_confirm)
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Policy: vm_provision category + confirm=true.

        Returns: {ok, id, name, state, generation, vhd_path,
        parent_vhd_path, parent_made_read_only} or the failure envelope.
        """
        return _run_guest_tool(
            "hyperv_vm_clone", name, "vm_provision",
            media.vm_clone, _cfg(), name, parent_vhd_path, vhd_path,
            memory_mb=memory_mb, cpu_count=cpu_count, generation=generation,
            switch_name=switch_name, confirm=confirm,
        )

    @mcp.tool()
    def hyperv_vm_remove(
        vm_name: str = "", delete_disks: bool = False, confirm: bool = False,
        vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
        detach: bool = False, idempotency_key: str = "",
    ) -> dict:
        """Remove a stopped VM by GUID, optionally deleting its OWN disk
        files (issue #31). Requires state Off (hyperv_stop_vm otherwise).
        Differencing ancestors (the golden parent) and anything outside
        host_write_roots are NEVER deleted — every kept path is reported
        with a reason; the post-removal checkpoint merge is waited out
        (bounded, timeout reported as retryable). When
        agent_isolation.cleanup_provider names a registered provider, the
        removal consults it BEFORE any deletion work and refuses
        fail-closed on PENDING/UNKNOWN/FAILED or an unregistered name
        (only the literal "none" — the default — skips the consult).

        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            delete_disks: Also delete this VM's own disk files (never the parent)
            confirm: Must be true (the tool's destructive category + require_confirm)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
            detach: Detach: report the accepted operation and finish in background
            idempotency_key: Optional caller-managed key for idempotent retries
        Policy: vm_remove category + confirm=true.

        Returns: {ok, status, vm_name} (deleted[]/kept[{path, reason}]
        additionally present with delete_disks=true) or the failure
        envelope (+ holder on busy).
        """
        return _run_guest_tool(
            "hyperv_vm_remove", vm_name, "vm_remove",
            media.vm_remove, _cfg(), vm_name,
            delete_disks=delete_disks, confirm=confirm, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_deployment_status(
        vm_name: str = "", vm_id: str = "",
    ) -> dict:
        """Credential-free deployment readiness from host-side signals
        (issue #32): VM state + the Heartbeat integration service + KVP
        GuestIntrinsicExchangeItems combined into one phase answer.
        Never resolves guest credentials; os_ready never means PowerShell
        Direct credentials work. Read-only: no category, no confirm.

        Phases: off / suspended / heartbeat_disabled / no_guest_signal /
        os_ready / os_unresponsive / degraded (a Running+enabled+OK-
        heartbeat+no-KVP row retained from the reviewed table).
        guest.* and kvp.* always read the heartbeat-gated view so stale
        pairs never surface as the guest's identity.


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
        Returns: {ok, phase, phase_basis, vm_id, state, uptime_s,
        heartbeat{enabled, primary_status, application_status},
        guest{os_name, os_build, fqdn, ipv4[], ipv6[]},
        kvp{available, items}, checked_at, vm_name}.
        """
        return _run_guest_tool(
            "hyperv_deployment_status", vm_name, "read",
            readiness.deployment_status, _cfg(), vm_name, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_harvest_offline_logs(
        vm_name: str = "", dest_dir: str = "", vm_id: str = "",
    ) -> dict:
        """Harvest deployment logs from a stopped VM's virtual disk when the
        guest never boots (issue #33): mounts the Off VM's disk chain
        read-only (Mount-VHD -ReadOnly -NoDriveLetter), copies the FIXED
        documented log set (Panther setupact/setuperr, BDD.log, smsts.log
        variants) with backup semantics into dest_dir under
        host_write_roots, SHA-256 hashes every file and always dismounts.
        Requires SeBackupPrivilege (elevated). Policy: offline_harvest
        category (read-only, no confirm); no guest credentials.


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            dest_dir: Directory on the host to copy the harvested logs into
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
        Returns: {ok, vm_id, vm_name, dest_dir,
        files[{volume, source, dest, size, sha256, last_write_utc}],
        missing[], skipped[{volume, reason}], truncated}.
        source is the guest-relative log path (correlatable with the fixed
        LOG_PATHS set and missing[]); files[].size and sha256 are
        re-derived in Python from the copied bytes; truncated reports
        engaged caps (per-file/total).
        """
        return _run_guest_tool(
            "hyperv_harvest_offline_logs", vm_name, "offline_harvest",
            harvest.harvest_offline_logs, _cfg(), vm_name,
            dest_dir=dest_dir, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_disk_add(
        vm_name: str = "", path: str = "", size_gb: int = 0,
        controller_type: str = "SCSI", confirm: bool = False, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Create and attach an additional VHDX (for multi-disk deployment
        tests). Policy: vm_provision + confirm=true.

        Args:
            vm_name: Name of the VM
            vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            path: Path of the VHDX to attach
            size_gb: Size in GB for the new VHDX
            controller_type: Disk controller type (default SCSI)
            confirm: Must be true (the tool's destructive category + require_confirm)
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id

        Returns: {ok, vhd_path, disk_count} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
        disk_count is null if the post-add read failed (the disk is attached
        either way).
        """
        return _run_guest_tool(
            "hyperv_vm_disk_add", vm_name, "vm_provision",
            media.vm_disk_add, _cfg(), vm_name,
            path=path, size_gb=size_gb, controller_type=controller_type,
            confirm=confirm, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_disk_list(vm_name: str = "", vm_id: str = "") -> dict:
        """List the VM's hard disks (controller type/number, LUN, path) —
        use to verify disk topology before deployment runs.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
        Returns: {ok, disks: [...]}
        """
        return _run_guest_tool(
            "hyperv_vm_disk_list", vm_name, "read",
            media.vm_disk_list, _cfg(), vm_name, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_media_attach(
        vm_name: str = "", iso_path: str = "", vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Attach an ISO to a virtual DVD drive (Add-VMDvdDrive). Verify the
        ISO is the intended, freshly built media before claiming a deployment
        tests new fixes. Policy: media category (reversible, no confirm).
        iso_path requires host_read policy.

        Args:
            vm_name: Name of the VM
            vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            iso_path: Path of the ISO to attach (host_read policy)
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id

        Returns: {ok, iso_path, attached} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
        attached is null if the post-attach read failed (the ISO is attached
        either way).
        """
        return _run_guest_tool(
            "hyperv_vm_media_attach", vm_name, "media",
            media.vm_media_attach, _cfg(), vm_name, iso_path=iso_path, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_media_detach(
        vm_name: str = "", vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Detach all virtual DVD drives; returns the removed ISO paths.

        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Policy: media category (reversible, no confirm).

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given

        Returns: {ok, removed: [...]} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
        """
        return _run_guest_tool(
            "hyperv_vm_media_detach", vm_name, "media",
            media.vm_media_detach, _cfg(), vm_name, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_media_list(vm_name: str = "", vm_id: str = "") -> dict:
        """List virtual DVD drives and attached ISO paths.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
        Returns: {ok, media: [...]}
        """
        return _run_guest_tool(
            "hyperv_vm_media_list", vm_name, "read",
            media.vm_media_list, _cfg(), vm_name, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_firmware_get(vm_name: str = "", vm_id: str = "") -> dict:
        """Firmware state for Gen2 VMs: SecureBoot, template, boot order,
        TPM enabled. Generation 1 returns an explicit error.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
        Returns: {ok, secure_boot, secure_boot_template, boot_order, tpm_enabled}
        """
        return _run_guest_tool(
            "hyperv_vm_firmware_get", vm_name, "read",
            media.vm_firmware_get, _cfg(), vm_name, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_firmware_set_boot_order(
        vm_name: str = "", boot_type: str = "Drive", confirm: bool = False,
        vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Set the first boot device by type (Drive | Network | File) — e.g.
        boot from attached DVD media. Policy: vm_provision + confirm=true.
        Generation 1 returns an explicit error.

        Args:
            vm_name: Name of the VM
            vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            boot_type: First boot device type: Drive | Network | File
            confirm: Must be true (the tool's destructive category + require_confirm)
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id

        Returns: {ok, first_boot} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
        """
        return _run_guest_tool(
            "hyperv_vm_firmware_set_boot_order", vm_name, "vm_provision",
            media.vm_firmware_set_boot_order, _cfg(), vm_name,
            boot_type=boot_type, confirm=confirm, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_tpm_set(
        vm_name: str = "", *, enabled: bool, confirm: bool = False, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Enable or disable the virtual TPM (Gen2 only).
        Policy: vm_provision + confirm=true.

        Args:
            vm_name: Name of the VM
            enabled: REQUIRED — true to enable, false to disable (omission is
                     a schema error; it never silently defaults to disable)
            vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            confirm: Must be true (the tool's destructive category + require_confirm)
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id

        Returns: {ok, tpm_enabled, vm_name} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
        """
        return _run_guest_tool(
            "hyperv_vm_tpm_set", vm_name, "vm_provision",
            media.vm_tpm_set, _cfg(), vm_name,
            enabled=enabled, confirm=confirm, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_secureboot_set(
        vm_name: str = "", *, enabled: bool, template: str = "",
        confirm: bool = False, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Enable or disable Secure Boot (Gen2 only), optionally setting the
        template (e.g. MicrosoftWindows, MicrosoftUEFICertificateAuthority).
        Policy: vm_provision + confirm=true.

        Args:
            vm_name: Name of the VM
            enabled: REQUIRED — true to enable, false to disable (omission is
                     a schema error; it never silently defaults to disable)
            vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            template: Secure Boot template (e.g. MicrosoftWindows)
            confirm: Must be true (the tool's destructive category + require_confirm)
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id

        Returns: {ok, secure_boot, secure_boot_template, vm_name} or the
        failure envelope {ok: false, error, error_class, retryable,
        retry_after_ms} (+ holder on busy).
        """
        return _run_guest_tool(
            "hyperv_vm_secureboot_set", vm_name, "vm_provision",
            media.vm_secureboot_set, _cfg(), vm_name,
            enabled=enabled, template=template, confirm=confirm, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_get_video(vm_name: str = "", vm_id: str = "") -> dict:
        """Current VM video settings: the host-configured resolution type
        (returned Title-case: Single/Maximum/Default) and dimensions from
        Get-VMVideo, plus the observed head resolution read from
        Msvm_VideoHead (meaningful only while the VM is running; null
        otherwise). Read-only.

        vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given

        Read-only tool: takes no VM lock, so a busy envelope and its
        holder metadata can never appear here.


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
        Returns: {ok, resolution_type, horizontal, vertical,
                  observed_horizontal, observed_vertical, vm_name} or the
        failure envelope {ok: false, error, error_class, retryable,
        retry_after_ms}.
        """
        return _run_guest_tool(
            "hyperv_vm_get_video", vm_name, "read",
            media.vm_get_video, _cfg(), vm_name,
            vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_set_resolution(
        vm_name: str = "", width: int = 0, height: int = 0,
        resolution_type: str = "single", restart: bool = False,
        confirm: bool = False, vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Set the VM display resolution via Set-VMVideo so modern apps are
        not stuck at 1024x768. resolution_type "single" forces exactly
        width x height; "maximum" allows that size and smaller standard
        modes; "default" reverts and ignores width/height. The host REFUSES
        Set-VMVideo on a running VM: without restart=true the VM must be
        stopped (the change applies at its next start and the result says
        effective_after_restart: true). With restart=true the tool stops the
        VM first (hard power-off via TurnOff — NOT a graceful shutdown; an
        already-stopped VM is simply started), sets the mode while off, then
        starts it — behind the destructive stop category + confirm=true —
        and reports the observed post-start head (a mid-leg failure
        compensates with a best-effort start so the VM is not stranded
        off). Observed_* values come from Msvm_VideoHead, never from the
        request, and the guest's display driver may keep its own mode, so
        observed_* can differ from the configured values (or be null while
        the VM is off).
        Gen1 VMs are unverified; unsupported modes are refused by the host.
        Enhanced Session Mode is out of scope.
        Policy: display (no confirm); restart=true additionally
        destructive.stop + confirm=true. Audit category: "destructive" when
        restart=true (the power-cycle), else "display".

        Args:
            vm_name: Name of the VM
            width: Horizontal resolution in pixels (160..4096; required
                   unless resolution_type is "default")
            height: Vertical resolution in pixels (160..4096; required
                    unless resolution_type is "default")
            resolution_type: single | maximum | default
            restart: stop/start the VM now so the mode applies immediately
            confirm: required for the stop/start when restart=true
            vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id

        Returns: {ok, resolution_type, horizontal, vertical,
                  observed_horizontal, observed_vertical,
                  effective_after_restart, vm_name} (state added on the
                  restart path) or the failure envelope {ok: false, error,
                  error_class, retryable, retry_after_ms} (+ holder on busy).
        """
        return _run_guest_tool(
            "hyperv_vm_set_resolution", vm_name,
            "destructive" if restart else "display",
            media.vm_set_resolution, _cfg(), vm_name,
            width=width, height=height, resolution_type=resolution_type,
            restart=restart, confirm=confirm, vm_id=vm_id,
        )

    @mcp.tool()
    def hyperv_vm_network_set(
        vm_name: str = "", switch_name: str = "", vm_id: str = "",
        lease_id: str = "", fencing_token: int = 0,
    ) -> dict:
        """Connect the VM's network adapter to a virtual switch.
        Policy: media category (reversible, no confirm).

        Args:
            vm_name: Name of the VM
            vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            switch_name: Virtual switch name to connect the adapter to
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id

        Returns: {ok, switch_name} or {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
        """
        return _run_guest_tool(
            "hyperv_vm_network_set", vm_name, "media",
            media.vm_network_set, _cfg(), vm_name,
            switch_name=switch_name, vm_id=vm_id,
        )

    # ---- guest access diagnostics, repair, jobs, recovery, relay,
    # evidence (0.3.0). Cred tools come in dual variants like the guest
    # family above; job/relay follow-ups address the host-side registries
    # (credentials were resolved and stored at start time).

    if creds_allowed:
        # ------------------------------------------------------------------
        # In-session UI Automation helper surface (issue #29, Workstream F
        # PR 5). Read verbs need only VM policy + guest credentials; the
        # mutating verbs require destructive.ui_input; provisioning requires
        # destructive.ui_provision + confirm. All ten follow the dual (issue #137
        # added hyperv_ui_snapshot and hyperv_ui_act)
        # credential variants.
        # ------------------------------------------------------------------

        def _run_ui_tool(tool, vm_name, category, fn, *args,
                         cred_factory=None, ref_arg=False, **kwargs):
            """Run one UIA tool; every failure leaves as ONE audited envelope.

            The _run_guest_tool pattern: cred_factory resolves guest
            credentials INSIDE the audited region, so a CredentialError is an
            audited {ok:false, error_class:"credential"} envelope instead of
            a raw SDK ToolError, and the policy gates inside the verb run
            first. op.ok/op.error_class are set from the result dict BEFORE
            the audited region closes and the failure envelope is returned
            from INSIDE it, so an audit record's error_class always equals
            the envelope's. A BY-ID call (vm_name empty, vm_id given)
            resolves its target inside the region and the audit row adopts
            the RESOLVED display name (issue #8's audit clause): ref_arg=True
            verbs take the resolved VMRef in the vm_name slot (every verb but
            provision_helper accepts one, so no second resolution leg runs);
            provision_helper takes the resolved NAME (its signature resolves
            by name/id itself).
            """
            op = _audit(tool, vm_name, category)
            try:
                with op:
                    if not vm_name and kwargs.get("vm_id"):
                        ref = vmident.resolve(args[0], vm_id=kwargs.pop("vm_id"))
                        op.vm_name = ref.name
                        args = (args[0], ref if ref_arg else ref.name) + args[2:]
                    if cred_factory is not None:
                        kwargs["cred"] = cred_factory()
                    result = fn(*args, **kwargs)
                    if isinstance(result, dict):
                        op.ok = bool(result.get("ok", True))
                        op.error_class = str(result.get("error_class") or "")
                        display = result.get("vm_name") or result.get("name")
                        if not op.vm_name and display:
                            op.vm_name = str(display)
                        if not op.ok:
                            enriched = errors.enrich_failure(result)
                            op.error_class = enriched["error_class"]
                            return errors.failure_result(enriched)
                    return result
            except UrlElicitationRequiredError:
                raise
            except Exception as exc:
                return errors.failure_result(errors.envelope(exc))

        @mcp.tool()
        def hyperv_ui_inspect(
            vm_name: str = "", selector: dict | None = None,
            depth: int = 3, max_elements: int = 200,
            adapter: str = "",
            username: str = "", password: str = "", vm_id: str = "",
        ) -> dict:
            """Bounded UIA element tree from the guest's interactive session
            through the in-session helper (read verb: vm policy + guest
            credentials; the helper must be provisioned).

            Args:
                vm_name: Name of the VM
                selector: UIA selector scoping the walk (accepted keys:
                    automation_id, name, name_contains, control_type,
                    class_name, window_title, window_title_contains,
                    process_name, hwnd, index, scope); with a selector the
                    walk starts at the matched element, without it at the
                    FOREGROUND window (the scope key picks the breadth:
                    foreground default / window / all_windows)
                depth: Walk depth (1..32, default 3; one clamp shared with
                    evidence's PS Direct walk and the helper)
                max_elements: Element cap (1..500, default 200; the same
                    clamp as evidence's walk)
                adapter: "" (default) or "electron" — an Electron adapter
                    request is refused adapter_unapproved unless the helper
                    registration carries the adapter:electron capability
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                username/password: inline guest credentials (this variant)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, elements, truncated, tree, session, helper?, state_receipt} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            A successful read carries state_receipt (issue #140): a receipt id
            citable as verified_state_receipt on a commit-guarded
            hyperv_console_click. Failed reads mint nothing.
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_inspect", {"selector": selector})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_inspect", vm_name, "read", uia.inspect,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                ref_arg=True,
                selector=selector, depth=depth, max_elements=max_elements,
                adapter=adapter, vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_find(
            vm_name: str = "", selector: dict | None = None,
            element_id: str = "", ref: str = "", adapter: str = "",
            username: str = "", password: str = "", vm_id: str = "",
        ) -> dict:
            """Resolve element(s) by UIA selector, element_id or snapshot ref
            through the in-session helper (read verb: vm policy + guest
            credentials). Address the target by exactly one of selector,
            element_id or ref (issue #137); the refusal fires before any
            resolution or transport leg.

            Args:
                vm_name: Name of the VM
                selector: UIA selector (accepted keys: automation_id, name,
                    name_contains, control_type, class_name, window_title,
                    window_title_contains, process_name, hwnd, index,
                    scope); a selector with no window scope searches the
                    FOREGROUND window (scope: foreground default / window /
                    all_windows)
                element_id: a RuntimeId from a previous find/inspect
                    ("42:1024" form) — resolves the live element by id
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137; the snapshot id may be hex, the index decimal) —
                    resolves the element captured by that hyperv_ui_snapshot;
                    a stale or unknown ref passes through as error_class
                    stale_ref/unknown_ref pointing at a fresh snapshot,
                    never retried
                adapter: "" (default) or "electron" — refused
                    adapter_unapproved unless the registration carries the
                    adapter:electron capability
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                username/password: inline guest credentials (this variant)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, elements[], session, helper?, state_receipt} (an empty list is a
            no-match, never the desktop root) or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            A successful read carries state_receipt (issue #140): a receipt id
            citable as verified_state_receipt on a commit-guarded
            hyperv_console_click. Failed reads mint nothing.
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_find", {"selector": selector,
                                   "element_id": element_id, "ref": ref})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_find", vm_name, "read", uia.find,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                ref_arg=True,
                selector=selector, element_id=element_id or None, ref=ref,
                adapter=adapter, vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_invoke(
            vm_name: str = "", selector: dict | None = None,
            element_id: str = "", ref: str = "", lease_id: str = "",
            fencing_token: int = 0,
            username: str = "", password: str = "", vm_id: str = "",
        ) -> dict:
            """Invoke a UIA pattern on the target element. Needs
            destructive.ui_input; a locked session refuses with
            no_interactive_desktop. The dispatch tries Invoke, Toggle,
            SelectionItem and ExpandCollapse, then the msaa
            LegacyIAccessible bridge; the result names the pattern that
            fired and an unsupported element is refused
            unsupported_capability naming every pattern tried.

            Args:
                vm_name: Name of the VM
                selector: UIA selector — address the target by exactly one
                    of selector=, element_id= or ref= (a selector with no
                    window scope searches the FOREGROUND window; scope:
                    foreground / window / all_windows)
                element_id: a RuntimeId from a previous find/inspect
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137), as rendered by hyperv_ui_snapshot; a stale or
                    unknown ref passes through as error_class
                    stale_ref/unknown_ref, never retried
                lease_id: optional lease citation (issue #23) — the lease
                    gate runs before the body
                fencing_token: the lease's fencing token, with lease_id
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                username/password: inline guest credentials (this variant)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, invoked, pattern, session, helper?} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_invoke", {"selector": selector,
                                     "element_id": element_id, "ref": ref})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_invoke", vm_name, "console_input", uia.invoke,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                ref_arg=True,
                selector=selector, element_id=element_id or None, ref=ref,
                vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_set_value(
            vm_name: str = "", selector: dict | None = None, value: str = "",
            element_id: str = "", ref: str = "", lease_id: str = "",
            fencing_token: int = 0,
            username: str = "", password: str = "", vm_id: str = "",
            secret_ref: str = "",
        ) -> dict:
            """Set a UIA Value-pattern property. The value rides the framed
            stdin payload (never script text, never argv, never error text)
            and the result reports the length set, never the value. Needs
            destructive.ui_input; a locked session refuses with
            no_interactive_desktop.

            Args:
                vm_name: Name of the VM
                selector: UIA selector — address the target by exactly one
                    of selector=, element_id= or ref= (a selector with no
                    window scope searches the FOREGROUND window; scope:
                    foreground / window / all_windows)
                value: the text to set (<= 64 KiB)
                secret_ref: env:NAME or allowlisted file:PATH resolved host-side; the resolved value is set, only the length is reported (mutually exclusive with value)
                element_id: a RuntimeId from a previous find/inspect
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137), as rendered by hyperv_ui_snapshot; a stale or
                    unknown ref passes through as error_class
                    stale_ref/unknown_ref, never retried
                lease_id: optional lease citation (issue #23) — the lease
                    gate runs before the body
                fencing_token: the lease's fencing token, with lease_id
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                username/password: inline guest credentials (this variant)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, length_set, pattern, session, helper?} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_set_value", {"selector": selector,
                                        "element_id": element_id,
                                        "ref": ref})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_set_value", vm_name, "console_input", uia.set_value,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                ref_arg=True,
                selector=selector, value=value,
                element_id=element_id or None, ref=ref, vm_id=vm_id,
                secret_ref=secret_ref)

        @mcp.tool()
        def hyperv_ui_wait_for(
            vm_name: str = "", selector: dict | None = None, gone: bool = False,
            timeout_s: int = 30, element_id: str = "", ref: str = "",
            value: str | None = None, value_contains: str | None = None,
            state: dict | None = None,
            username: str = "", password: str = "", vm_id: str = "",
        ) -> dict:
            """Wait for a selector to appear (or, with gone=true, disappear),
            or for a value/state predicate to hold on the resolved element
            (issue #137). The wait runs as bounded guest-side slices (the
            per-VM lock is never held across the whole wait); a present
            element whose value/state does not match keeps the wait polling,
            and an expired predicate budget returns the LAST observed
            element with timed_out: true. Absence of a predicate is
            expressed by omitting the parameter (default None) — an empty
            string is a legitimate predicate value.

            Args:
                vm_name: Name of the VM
                selector: UIA selector waited for (accepted keys as find;
                    a selector with no window scope searches the FOREGROUND
                    window; scope: foreground / window / all_windows)
                gone: true waits for DISAPPEARANCE instead of appearance
                timeout_s: wait budget in seconds (1..120, default 30)
                element_id: a RuntimeId from a previous find/inspect —
                    address the target by exactly one of selector=,
                    element_id= or ref=
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137), as rendered by hyperv_ui_snapshot; a stale or
                    unknown ref passes through as error_class
                    stale_ref/unknown_ref, never retried
                value: wait until the element's state.value equals this
                    (empty string is a legitimate predicate; omit for none)
                value_contains: wait until the element's state.value
                    contains this substring
                state: wait until every given element/state property
                    matches (a non-empty dict; matching spans element-level
                    properties and the nested state block)
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                username/password: inline guest credentials (this variant)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, elements[] | gone, timed_out?, session, helper?, state_receipt} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            A settled OR budget-expired successful wait carries state_receipt
            (issue #140): a receipt id citable as verified_state_receipt on a
            commit-guarded hyperv_console_click. Failed reads mint nothing.
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_wait_for", {"selector": selector,
                                       "element_id": element_id, "ref": ref,
                                       "state": state})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_wait_for", vm_name, "read", uia.wait_for,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                ref_arg=True,
                selector=selector, gone=gone, timeout_s=timeout_s,
                element_id=element_id or None, ref=ref,
                value=value, value_contains=value_contains, state=state,
                vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_focus(
            vm_name: str = "", selector: dict | None = None,
            element_id: str = "", ref: str = "", lease_id: str = "",
            fencing_token: int = 0,
            username: str = "", password: str = "", vm_id: str = "",
        ) -> dict:
            """Focus the target element. Needs destructive.ui_input; a locked
            session refuses with no_interactive_desktop.

            Args:
                vm_name: Name of the VM
                selector: UIA selector — address the target by exactly one
                    of selector=, element_id= or ref= (a selector with no
                    window scope searches the FOREGROUND window; scope:
                    foreground / window / all_windows)
                element_id: a RuntimeId from a previous find/inspect
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137), as rendered by hyperv_ui_snapshot; a stale or
                    unknown ref passes through as error_class
                    stale_ref/unknown_ref, never retried
                lease_id: optional lease citation (issue #23) — the lease
                    gate runs before the body
                fencing_token: the lease's fencing token, with lease_id
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                username/password: inline guest credentials (this variant)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, focused, raised, session, helper?} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_focus", {"selector": selector,
                                    "element_id": element_id, "ref": ref})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_focus", vm_name, "console_input", uia.focus,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                ref_arg=True,
                selector=selector, element_id=element_id or None, ref=ref,
                vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_session_state(
            vm_name: str = "",
            username: str = "", password: str = "", vm_id: str = "",
        ) -> dict:
            """Session and lock state, foreground window, and helper facts
            (read verb: vm policy + guest credentials).

            Args:
                vm_name: Name of the VM
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                username/password: inline guest credentials (this variant)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, active_session_id, interactive_user, locked,
            foreground_window, session, helper, state_receipt} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            A successful read carries state_receipt (issue #140): a receipt
            id citable as verified_state_receipt on a commit-guarded
            hyperv_console_click. Failed reads mint nothing.
            """
            gate = _uia_prevalidate_result("hyperv_ui_session_state", {})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_session_state", vm_name, "read", uia.session_state,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                ref_arg=True, vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_helper_provision(
            vm_name: str = "", autologon: bool = True, confirm: bool = False,
            teardown: bool = False,
            test_profile: list[str] | None = None,
            lease_id: str = "", fencing_token: int = 0,
            username: str = "", password: str = "", vm_id: str = "",
        ) -> dict:
            """Install and start the in-session UIA helper, or — with
            teardown=true — remove everything it persisted. The helper ships
            into a fresh versioned ProgramData directory (the directory
            keeps ProgramData's default ACLs — no extra hardening ACL is
            applied), the autologon password is stored ONLY as the LSA
            secret DefaultPassword (no plain-text registry value), and a
            per-user AtLogOn scheduled task (Interactive, RunLevel Highest)
            starts the helper at logon. Re-provisioning is idempotent (the
            running helper and every previous helper directory are removed
            first); teardown stops the task, removes the helper directories,
            deletes the LSA secret, restores the Winlogon values and restores
            every setting a test-image profile changed.
            Disposable test images only: provisioning configures automatic
            logon with the guest credential.

            Args:
                vm_name: Name of the VM
                autologon: configure automatic logon for the guest account
                    (default true; ignored by teardown)
                confirm: Must be true (destructive.require_confirm)
                teardown: true removes the helper instead of installing it
                test_profile: optional test-image settings for a disposable
                    guest (issue #138) — ["default"] selects all seven:
                    no_display_timeout, no_sleep, no_lock_on_resume,
                    no_inactivity_lock, no_screen_saver, no_auto_update,
                    uac_on_desktop. Each setting's previous value is recorded
                    before it changes and restored at teardown
                lease_id: optional lease citation (issue #23) — the lease
                    gate runs before the body
                fencing_token: the lease's fencing token, with lease_id
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                username/password: inline guest credentials (this variant)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, autologon_configured, task_registered,
            helper_version, helper_running, reboot_required, guest_uuid_read,
            helper_dir, test_profile} — or, with teardown=true, {ok, torn_down,
            task_unregistered, helper_directories_removed,
            lsa_secret_deleted, autologon_restored, profile_restored} — or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            gate = _uia_prevalidate_result("hyperv_ui_helper_provision", {})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_helper_provision", vm_name, "destructive",
                uia.provision_helper,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                autologon=autologon, confirm=confirm, teardown=teardown,
                test_profile=test_profile,
                vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_snapshot(
            vm_name: str = "", selector: dict | None = None,
            max_elements: int = 250, adapter: str = "",
            username: str = "", password: str = "", vm_id: str = "",
        ) -> dict:
            """One compact element snapshot of one window through the
            in-session helper (read verb, issue #137: vm policy + guest
            credentials; the helper must be provisioned). The foreground
            window by default; window selectors (hwnd / window_title /
            window_title_contains / process_name) pick the window — a
            selector with no window scope searches the FOREGROUND window
            (scope: foreground / window / all_windows restores the breadth).
            Returns snapshot_id plus one entry per element (ref /
            control_type / name / state / rect / depth) and a rendered
            "text" block with ONE compact line per element
            (<ref> <ControlType> <Name> [<state-summary>] <rect>), entries
            in order, indented by depth. The refs (grammar
            s<snapshot>:<index>; the snapshot id may be hex, the index
            decimal) are the element addresses for hyperv_ui_act and the
            ref= parameter of the other element tools. A successful read
            mints a state_receipt (issue #140).

            Args:
                vm_name: Name of the VM
                selector: optional UIA selector picking the window
                    (accepted keys: hwnd, window_title,
                    window_title_contains, process_name, scope; a selector
                    with no window scope searches the FOREGROUND window)
                max_elements: element cap (1..500, default 250)
                adapter: "" (default) or "electron" — an Electron adapter
                    request is refused adapter_unapproved unless the helper
                    registration carries the adapter:electron capability
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                username/password: inline guest credentials (this variant)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, snapshot_id, entries[], text, session, helper?,
            state_receipt} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            Failed reads mint nothing.
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_snapshot", {"selector": selector})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_snapshot", vm_name, "read", uia.snapshot,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                ref_arg=True,
                selector=selector, max_elements=max_elements,
                adapter=adapter, vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_act(
            vm_name: str = "", selector: dict | None = None,
            element_id: str = "", ref: str = "", action: str = "",
            value: str | None = None, lease_id: str = "",
            fencing_token: int = 0,
            username: str = "", password: str = "", vm_id: str = "",
        ) -> dict:
            """One explicit element action (issue #137; mutating, lease-gated
            — no confirm flag). The action set is closed: invoke, toggle_on,
            toggle_off, select, expand, collapse, set_value, focus,
            scroll_into_view, click. Every action requires
            destructive.ui_input; click ADDITIONALLY requires
            console_input (both refusals fire before any resolution or
            transport leg). Address the target by exactly one of selector,
            element_id or ref. The click action is the seam: the helper
            validates the element is enabled, onscreen and exposes a
            clickable point (not_actionable otherwise, NO input sent) and
            the host dispatches exactly ONE synthetic-mouse click at the
            returned point through the console input surface. set_value's
            value rides the framed stdin payload only and the result
            reports the length set, never the value.

            Args:
                vm_name: Name of the VM
                selector: UIA selector — address the target by exactly one
                    of selector=, element_id= or ref= (a selector with no
                    window scope searches the FOREGROUND window; scope:
                    foreground / window / all_windows)
                element_id: a RuntimeId from a previous find/inspect
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137), as rendered by hyperv_ui_snapshot; a stale or
                    unknown ref passes through as error_class
                    stale_ref/unknown_ref, never retried — take a fresh
                    hyperv_ui_snapshot
                action: one of invoke, toggle_on, toggle_off, select,
                    expand, collapse, set_value, focus, scroll_into_view,
                    click
                value: the text to set (set_value only, <= 64 KiB; rides
                    the framed payload, never script text; the result
                    reports the length only)
                lease_id: optional lease citation (issue #23) — the lease
                    gate runs before the body
                fencing_token: the lease's fencing token, with lease_id
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                username/password: inline guest credentials (this variant)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: destructive.ui_input for every action; the click action
            additionally requires console_input; denials return policy envelopes.

            Returns: {ok, action, pattern?, state?, point?/click? (the click
            action), length_set? (set_value), session, helper?} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_act", {"selector": selector,
                                  "element_id": element_id, "ref": ref,
                                  "action": action, "value": value})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_act", vm_name, "console_input", uia.act,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                ref_arg=True,
                selector=selector, element_id=element_id or None, ref=ref,
                action=action, value=value, vm_id=vm_id)

    else:
        # ------------------------------------------------------------------
        # In-session UI Automation helper surface (issue #29, Workstream F
        # PR 5). Read verbs need only VM policy + guest credentials; the
        # mutating verbs require destructive.ui_input; provisioning requires
        # destructive.ui_provision + confirm. All ten follow the dual (issue #137
        # added hyperv_ui_snapshot and hyperv_ui_act)
        # credential variants.
        # ------------------------------------------------------------------

        def _run_ui_tool(tool, vm_name, category, fn, *args,
                         cred_factory=None, ref_arg=False, **kwargs):
            """Run one UIA tool; every failure leaves as ONE audited envelope.

            The _run_guest_tool pattern: cred_factory resolves guest
            credentials INSIDE the audited region, so a CredentialError is an
            audited {ok:false, error_class:"credential"} envelope instead of
            a raw SDK ToolError, and the policy gates inside the verb run
            first. op.ok/op.error_class are set from the result dict BEFORE
            the audited region closes and the failure envelope is returned
            from INSIDE it, so an audit record's error_class always equals
            the envelope's. A BY-ID call (vm_name empty, vm_id given)
            resolves its target inside the region and the audit row adopts
            the RESOLVED display name (issue #8's audit clause): ref_arg=True
            verbs take the resolved VMRef in the vm_name slot (every verb but
            provision_helper accepts one, so no second resolution leg runs);
            provision_helper takes the resolved NAME (its signature resolves
            by name/id itself).
            """
            op = _audit(tool, vm_name, category)
            try:
                with op:
                    if not vm_name and kwargs.get("vm_id"):
                        ref = vmident.resolve(args[0], vm_id=kwargs.pop("vm_id"))
                        op.vm_name = ref.name
                        args = (args[0], ref if ref_arg else ref.name) + args[2:]
                    if cred_factory is not None:
                        kwargs["cred"] = cred_factory()
                    result = fn(*args, **kwargs)
                    if isinstance(result, dict):
                        op.ok = bool(result.get("ok", True))
                        op.error_class = str(result.get("error_class") or "")
                        display = result.get("vm_name") or result.get("name")
                        if not op.vm_name and display:
                            op.vm_name = str(display)
                        if not op.ok:
                            enriched = errors.enrich_failure(result)
                            op.error_class = enriched["error_class"]
                            return errors.failure_result(enriched)
                    return result
            except UrlElicitationRequiredError:
                raise
            except Exception as exc:
                return errors.failure_result(errors.envelope(exc))

        @mcp.tool()
        def hyperv_ui_inspect(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", selector: dict | None = None,
            depth: int = 3, max_elements: int = 200,
            adapter: str = "",
            vm_id: str = "",
        ) -> dict:
            """Bounded UIA element tree from the guest's interactive session
            through the in-session helper (read verb: vm policy + guest
            credentials; the helper must be provisioned).

            Args:
                vm_name: Name of the VM
                selector: UIA selector scoping the walk (accepted keys:
                    automation_id, name, name_contains, control_type,
                    class_name, window_title, window_title_contains,
                    process_name, hwnd, index, scope); with a selector the
                    walk starts at the matched element, without it at the
                    FOREGROUND window (the scope key picks the breadth:
                    foreground default / window / all_windows)
                depth: Walk depth (1..32, default 3; one clamp shared with
                    evidence's PS Direct walk and the helper)
                max_elements: Element cap (1..500, default 200; the same
                    clamp as evidence's walk)
                adapter: "" (default) or "electron" — an Electron adapter
                    request is refused adapter_unapproved unless the helper
                    registration carries the adapter:electron capability
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, elements, truncated, tree, session, helper?, state_receipt} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            A successful read carries state_receipt (issue #140): a receipt id
            citable as verified_state_receipt on a commit-guarded
            hyperv_console_click. Failed reads mint nothing.
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_inspect", {"selector": selector})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_inspect", vm_name, "read", uia.inspect,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id)),
                ref_arg=True,
                selector=selector, depth=depth, max_elements=max_elements,
                adapter=adapter, vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_find(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", selector: dict | None = None,
            element_id: str = "", ref: str = "", adapter: str = "",
            vm_id: str = "",
        ) -> dict:
            """Resolve element(s) by UIA selector, element_id or snapshot ref
            through the in-session helper (read verb: vm policy + guest
            credentials). Address the target by exactly one of selector,
            element_id or ref (issue #137); the refusal fires before any
            resolution or transport leg.

            Args:
                vm_name: Name of the VM
                selector: UIA selector (accepted keys: automation_id, name,
                    name_contains, control_type, class_name, window_title,
                    window_title_contains, process_name, hwnd, index,
                    scope); a selector with no window scope searches the
                    FOREGROUND window (scope: foreground default / window /
                    all_windows)
                element_id: a RuntimeId from a previous find/inspect
                    ("42:1024" form) — resolves the live element by id
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137; the snapshot id may be hex, the index decimal) —
                    resolves the element captured by that hyperv_ui_snapshot;
                    a stale or unknown ref passes through as error_class
                    stale_ref/unknown_ref pointing at a fresh snapshot,
                    never retried
                adapter: "" (default) or "electron" — refused
                    adapter_unapproved unless the registration carries the
                    adapter:electron capability
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, elements[], session, helper?, state_receipt} (an empty list is a
            no-match, never the desktop root) or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            A successful read carries state_receipt (issue #140): a receipt id
            citable as verified_state_receipt on a commit-guarded
            hyperv_console_click. Failed reads mint nothing.
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_find", {"selector": selector,
                                   "element_id": element_id, "ref": ref})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_find", vm_name, "read", uia.find,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id)),
                ref_arg=True,
                selector=selector, element_id=element_id or None, ref=ref,
                adapter=adapter, vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_invoke(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", selector: dict | None = None,
            element_id: str = "", ref: str = "", lease_id: str = "",
            fencing_token: int = 0,
            vm_id: str = "",
        ) -> dict:
            """Invoke a UIA pattern on the target element. Needs
            destructive.ui_input; a locked session refuses with
            no_interactive_desktop. The dispatch tries Invoke, Toggle,
            SelectionItem and ExpandCollapse, then the msaa
            LegacyIAccessible bridge; the result names the pattern that
            fired and an unsupported element is refused
            unsupported_capability naming every pattern tried.

            Args:
                vm_name: Name of the VM
                selector: UIA selector — address the target by exactly one
                    of selector=, element_id= or ref= (a selector with no
                    window scope searches the FOREGROUND window; scope:
                    foreground / window / all_windows)
                element_id: a RuntimeId from a previous find/inspect
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137), as rendered by hyperv_ui_snapshot; a stale or
                    unknown ref passes through as error_class
                    stale_ref/unknown_ref, never retried
                lease_id: optional lease citation (issue #23) — the lease
                    gate runs before the body
                fencing_token: the lease's fencing token, with lease_id
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, invoked, pattern, session, helper?} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_invoke", {"selector": selector,
                                     "element_id": element_id, "ref": ref})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_invoke", vm_name, "console_input", uia.invoke,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id)),
                ref_arg=True,
                selector=selector, element_id=element_id or None, ref=ref,
                vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_set_value(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", selector: dict | None = None, value: str = "",
            element_id: str = "", ref: str = "", lease_id: str = "",
            fencing_token: int = 0,
            vm_id: str = "",
            secret_ref: str = "",
        ) -> dict:
            """Set a UIA Value-pattern property. The value rides the framed
            stdin payload (never script text, never argv, never error text)
            and the result reports the length set, never the value. Needs
            destructive.ui_input; a locked session refuses with
            no_interactive_desktop.

            Args:
                vm_name: Name of the VM
                selector: UIA selector — address the target by exactly one
                    of selector=, element_id= or ref= (a selector with no
                    window scope searches the FOREGROUND window; scope:
                    foreground / window / all_windows)
                value: the text to set (<= 64 KiB)
                secret_ref: env:NAME or allowlisted file:PATH resolved host-side; the resolved value is set, only the length is reported (mutually exclusive with value)
                element_id: a RuntimeId from a previous find/inspect
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137), as rendered by hyperv_ui_snapshot; a stale or
                    unknown ref passes through as error_class
                    stale_ref/unknown_ref, never retried
                lease_id: optional lease citation (issue #23) — the lease
                    gate runs before the body
                fencing_token: the lease's fencing token, with lease_id
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, length_set, pattern, session, helper?} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_set_value", {"selector": selector,
                                        "element_id": element_id,
                                        "ref": ref})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_set_value", vm_name, "console_input", uia.set_value,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id)),
                ref_arg=True,
                selector=selector, value=value,
                element_id=element_id or None, ref=ref, vm_id=vm_id,
                secret_ref=secret_ref)

        @mcp.tool()
        def hyperv_ui_wait_for(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", selector: dict | None = None, gone: bool = False,
            timeout_s: int = 30, element_id: str = "", ref: str = "",
            value: str | None = None, value_contains: str | None = None,
            state: dict | None = None,
            vm_id: str = "",
        ) -> dict:
            """Wait for a selector to appear (or, with gone=true, disappear),
            or for a value/state predicate to hold on the resolved element
            (issue #137). The wait runs as bounded guest-side slices (the
            per-VM lock is never held across the whole wait); a present
            element whose value/state does not match keeps the wait polling,
            and an expired predicate budget returns the LAST observed
            element with timed_out: true. Absence of a predicate is
            expressed by omitting the parameter (default None) — an empty
            string is a legitimate predicate value.

            Args:
                vm_name: Name of the VM
                selector: UIA selector waited for (accepted keys as find;
                    a selector with no window scope searches the FOREGROUND
                    window; scope: foreground / window / all_windows)
                gone: true waits for DISAPPEARANCE instead of appearance
                timeout_s: wait budget in seconds (1..120, default 30)
                element_id: a RuntimeId from a previous find/inspect —
                    address the target by exactly one of selector=,
                    element_id= or ref=
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137), as rendered by hyperv_ui_snapshot; a stale or
                    unknown ref passes through as error_class
                    stale_ref/unknown_ref, never retried
                value: wait until the element's state.value equals this
                    (empty string is a legitimate predicate; omit for none)
                value_contains: wait until the element's state.value
                    contains this substring
                state: wait until every given element/state property
                    matches (a non-empty dict; matching spans element-level
                    properties and the nested state block)
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, elements[] | gone, timed_out?, session, helper?, state_receipt} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            A settled OR budget-expired successful wait carries state_receipt
            (issue #140): a receipt id citable as verified_state_receipt on a
            commit-guarded hyperv_console_click. Failed reads mint nothing.
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_wait_for", {"selector": selector,
                                       "element_id": element_id, "ref": ref,
                                       "state": state})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_wait_for", vm_name, "read", uia.wait_for,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id)),
                ref_arg=True,
                selector=selector, gone=gone, timeout_s=timeout_s,
                element_id=element_id or None, ref=ref,
                value=value, value_contains=value_contains, state=state,
                vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_focus(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", selector: dict | None = None,
            element_id: str = "", ref: str = "", lease_id: str = "",
            fencing_token: int = 0,
            vm_id: str = "",
        ) -> dict:
            """Focus the target element. Needs destructive.ui_input; a locked
            session refuses with no_interactive_desktop.

            Args:
                vm_name: Name of the VM
                selector: UIA selector — address the target by exactly one
                    of selector=, element_id= or ref= (a selector with no
                    window scope searches the FOREGROUND window; scope:
                    foreground / window / all_windows)
                element_id: a RuntimeId from a previous find/inspect
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137), as rendered by hyperv_ui_snapshot; a stale or
                    unknown ref passes through as error_class
                    stale_ref/unknown_ref, never retried
                lease_id: optional lease citation (issue #23) — the lease
                    gate runs before the body
                fencing_token: the lease's fencing token, with lease_id
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, focused, raised, session, helper?} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_focus", {"selector": selector,
                                    "element_id": element_id, "ref": ref})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_focus", vm_name, "console_input", uia.focus,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id)),
                ref_arg=True,
                selector=selector, element_id=element_id or None, ref=ref,
                vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_session_state(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "",
            vm_id: str = "",
        ) -> dict:
            """Session and lock state, foreground window, and helper facts
            (read verb: vm policy + guest credentials).

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, active_session_id, interactive_user, locked,
            foreground_window, session, helper, state_receipt} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            A successful read carries state_receipt (issue #140): a receipt
            id citable as verified_state_receipt on a commit-guarded
            hyperv_console_click. Failed reads mint nothing.
            """
            gate = _uia_prevalidate_result("hyperv_ui_session_state", {})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_session_state", vm_name, "read", uia.session_state,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id)),
                ref_arg=True, vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_helper_provision(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", autologon: bool = True, confirm: bool = False,
            teardown: bool = False,
            test_profile: list[str] | None = None,
            lease_id: str = "", fencing_token: int = 0,
            vm_id: str = "",
        ) -> dict:
            """Install and start the in-session UIA helper, or — with
            teardown=true — remove everything it persisted. The helper ships
            into a fresh versioned ProgramData directory (the directory
            keeps ProgramData's default ACLs — no extra hardening ACL is
            applied), the autologon password is stored ONLY as the LSA
            secret DefaultPassword (no plain-text registry value), and a
            per-user AtLogOn scheduled task (Interactive, RunLevel Highest)
            starts the helper at logon. Re-provisioning is idempotent (the
            running helper and every previous helper directory are removed
            first); teardown stops the task, removes the helper directories,
            deletes the LSA secret, restores the Winlogon values and restores
            every setting a test-image profile changed.
            Disposable test images only: provisioning configures automatic
            logon with the guest credential.

            Args:
                vm_name: Name of the VM
                autologon: configure automatic logon for the guest account
                    (default true; ignored by teardown)
                confirm: Must be true (destructive.require_confirm)
                teardown: true removes the helper instead of installing it
                test_profile: optional test-image settings for a disposable
                    guest (issue #138) — ["default"] selects all seven:
                    no_display_timeout, no_sleep, no_lock_on_resume,
                    no_inactivity_lock, no_screen_saver, no_auto_update,
                    uac_on_desktop. Each setting's previous value is recorded
                    before it changes and restored at teardown
                lease_id: optional lease citation (issue #23) — the lease
                    gate runs before the body
                fencing_token: the lease's fencing token, with lease_id
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, autologon_configured, task_registered,
            helper_version, helper_running, reboot_required, guest_uuid_read,
            helper_dir, test_profile} — or, with teardown=true, {ok, torn_down,
            task_unregistered, helper_directories_removed,
            lsa_secret_deleted, autologon_restored, profile_restored} — or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            gate = _uia_prevalidate_result("hyperv_ui_helper_provision", {})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_helper_provision", vm_name, "destructive",
                uia.provision_helper,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id)),
                autologon=autologon, confirm=confirm, teardown=teardown,
                test_profile=test_profile,
                vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_snapshot(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", selector: dict | None = None,
            max_elements: int = 250, adapter: str = "",
            vm_id: str = "",
        ) -> dict:
            """One compact element snapshot of one window through the
            in-session helper (read verb, issue #137: vm policy + guest
            credentials; the helper must be provisioned). The foreground
            window by default; window selectors (hwnd / window_title /
            window_title_contains / process_name) pick the window — a
            selector with no window scope searches the FOREGROUND window
            (scope: foreground / window / all_windows restores the breadth).
            Returns snapshot_id plus one entry per element (ref /
            control_type / name / state / rect / depth) and a rendered
            "text" block with ONE compact line per element
            (<ref> <ControlType> <Name> [<state-summary>] <rect>), entries
            in order, indented by depth. The refs (grammar
            s<snapshot>:<index>; the snapshot id may be hex, the index
            decimal) are the element addresses for hyperv_ui_act and the
            ref= parameter of the other element tools. A successful read
            mints a state_receipt (issue #140).

            Args:
                vm_name: Name of the VM
                selector: optional UIA selector picking the window
                    (accepted keys: hwnd, window_title,
                    window_title_contains, process_name, scope; a selector
                    with no window scope searches the FOREGROUND window)
                max_elements: element cap (1..500, default 250)
                adapter: "" (default) or "electron" — an Electron adapter
                    request is refused adapter_unapproved unless the helper
                    registration carries the adapter:electron capability
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: see the summary; denials return policy envelopes.

            Returns: {ok, snapshot_id, entries[], text, session, helper?,
            state_receipt} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            Failed reads mint nothing.
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_snapshot", {"selector": selector})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_snapshot", vm_name, "read", uia.snapshot,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id)),
                ref_arg=True,
                selector=selector, max_elements=max_elements,
                adapter=adapter, vm_id=vm_id)

        @mcp.tool()
        def hyperv_ui_act(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", selector: dict | None = None,
            element_id: str = "", ref: str = "", action: str = "",
            value: str | None = None, lease_id: str = "",
            fencing_token: int = 0,
            vm_id: str = "",
        ) -> dict:
            """One explicit element action (issue #137; mutating, lease-gated
            — no confirm flag). The action set is closed: invoke, toggle_on,
            toggle_off, select, expand, collapse, set_value, focus,
            scroll_into_view, click. Every action requires
            destructive.ui_input; click ADDITIONALLY requires
            console_input (both refusals fire before any resolution or
            transport leg). Address the target by exactly one of selector,
            element_id or ref. The click action is the seam: the helper
            validates the element is enabled, onscreen and exposes a
            clickable point (not_actionable otherwise, NO input sent) and
            the host dispatches exactly ONE synthetic-mouse click at the
            returned point through the console input surface. set_value's
            value rides the framed stdin payload only and the result
            reports the length set, never the value.

            Args:
                vm_name: Name of the VM
                selector: UIA selector — address the target by exactly one
                    of selector=, element_id= or ref= (a selector with no
                    window scope searches the FOREGROUND window; scope:
                    foreground / window / all_windows)
                element_id: a RuntimeId from a previous find/inspect
                ref: a snapshot element ref, s<snapshot>:<index> (issue
                    #137), as rendered by hyperv_ui_snapshot; a stale or
                    unknown ref passes through as error_class
                    stale_ref/unknown_ref, never retried — take a fresh
                    hyperv_ui_snapshot
                action: one of invoke, toggle_on, toggle_off, select,
                    expand, collapse, set_value, focus, scroll_into_view,
                    click
                value: the text to set (set_value only, <= 64 KiB; rides
                    the framed payload, never script text; the result
                    reports the length only)
                lease_id: optional lease citation (issue #23) — the lease
                    gate runs before the body
                fencing_token: the lease's fencing token, with lease_id
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
            Policy: destructive.ui_input for every action; the click action
            additionally requires console_input; denials return policy envelopes.

            Returns: {ok, action, pattern?, state?, point?/click? (the click
            action), length_set? (set_value), session, helper?} or
            {ok: false, error, error_class, retryable, retry_after_ms} (+ holder on busy).
            """
            gate = _uia_prevalidate_result(
                "hyperv_ui_act", {"selector": selector,
                                  "element_id": element_id, "ref": ref,
                                  "action": action, "value": value})
            if gate is not None:
                return gate
            return _run_ui_tool(
                "hyperv_ui_act", vm_name, "console_input", uia.act,
                _cfg(), vm_name,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id)),
                ref_arg=True,
                selector=selector, element_id=element_id or None, ref=ref,
                action=action, value=value, vm_id=vm_id)


    if creds_allowed:

        @mcp.tool()
        def hyperv_diagnose_vm_access(
            vm_name: str = "", timeout_ms: int = 90000,
            username: str = "", password: str = "",
            vm_id: str = "",
        ) -> dict:
            """One-call guest access diagnostic: host VM state, guest
            identity, current guest IPs, PowerShell Direct availability,
            sshd/WinRM service state, SSH/WinRM listeners, and findings
            naming the exact failure (e.g. SSH bound to obsolete guest IPs).
            Read-only (vm policy only).

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                timeout_ms: Per-call timeout in milliseconds
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)

            Returns: {ok, vm_name, vm, ps_direct, guest, findings, checked_at}.
            """
            return _run_guest_tool(
                "hyperv_diagnose_vm_access", vm_name, "read",
                diagnostics.diagnose_vm_access, _cfg(), vm_name,
                timeout_ms=timeout_ms, vm_id=vm_id,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

        @mcp.tool()
        def hyperv_repair_guest_access(
            vm_name: str = "", apply: bool = False, confirm: bool = False,
            username: str = "", password: str = "",
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
            intended_bindings: list[str] | None = None,
        ) -> dict:
            """Propose (dry run, default) or apply narrow guest access fixes:
            stale SSH ListenAddress bindings rewritten to the operator's
            intended_bindings (config backed up first; never a guessed
            replacement — absent/invalid/ambiguous intent leaves the rewrite
            decision_required and not attempted), starting stopped sshd/WinRM,
            enabling EXISTING disabled firewall allow rules (firewall repair
            may widen an existing disabled Any-port rule, disclosed in the
            plan text). Apply requires guest_repair=true AND confirm=true;
            every applied change is re-verified and reported with separate
            apply_outcome/observation/postcondition channels.
            Guest floor (distinct from the console tool family, whose
            host-console input works from firmware/WinPE with no guest OS
            running): repair needs a RUNNING guest reachable over
            PowerShell Direct — it cannot act on a stopped or pre-boot VM.

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                apply: Propose only by default; pass true with confirm to apply repairs
                confirm: Must be true (the tool's destructive category + require_confirm)
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
                intended_bindings: Operator intent for stale ListenAddress rewrites -
                    one address applied to every stale line, or one per line; absent,
                    invalid, or length-ambiguous intent leaves the rewrite
                    decision_required (never a guessed replacement)

            Returns: {ok, vm_name, applied, plan, changes,
            verification_findings[, backup_path]}.
            """
            return _run_guest_tool(
                "hyperv_repair_guest_access", vm_name, "guest_repair",
                repair.repair_guest_access, _cfg(), vm_name,
                apply=apply, confirm=confirm, vm_id=vm_id,
                intended_bindings=intended_bindings,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

        @mcp.tool()
        def hyperv_guest_job_start(
            vm_name: str = "", command: str = "", args: list[str] | None = None,
            cwd: str = "", timeout_ms: int = 60000,
            username: str = "", password: str = "",
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        ) -> dict:
            """Start a guest command as a managed job WITHOUT waiting.
            Returns a job_id plus the guest PID, the process start time used
            to identify it, and the output-file paths; poll with
            hyperv_guest_job_status, read with hyperv_guest_job_output, stop
            that process and its descendants with hyperv_guest_job_stop
            (descendants are killed even when the wrapper already exited).
            The wrapper records the observed outcome — a native exit code,
            or 1 for a failed cmdlet / command-not-found; caveat: a .ps1
            target whose final statement is a failed cmdlet without an
            explicit exit records the last code the script set (0 when it
            never set one), because PS 5.1 does not propagate a failed
            callee across the script boundary.
            Non-elevated (elevated start cannot capture output).

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                command: The executable or shell command to run in the guest
                args: Argument list passed to the command
                cwd: Working directory for the guest command
                timeout_ms: Per-call timeout in milliseconds
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id

            Returns: {ok, job_id, vm_name, pid, start_time_ticks, job_dir, out_path, err_path, exit_path, started_at}.
            """
            return _run_guest_tool(
                "hyperv_guest_job_start", vm_name, "exec",
                guestjobs.job_start, _cfg(), vm_name, command, args, cwd,
                timeout_ms=timeout_ms, vm_id=vm_id,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                owner=auditlog.current_agent_id(),
            )

        @mcp.tool()
        def hyperv_wait_guest_recovery(
            vm_name: str = "", services: list[str] | None = None,
            processes: list[str] | None = None, timeout_s: int = 300,
            interval_s: int = 3, username: str = "", password: str = "",
            vm_id: str = "",
        detach: bool = False, idempotency_key: str = "",
        ) -> dict:
            """After a restart, wait (bounded) for PowerShell Direct to
            answer, then verify each named service is Running and each named
            process exists; reports per-item results and what failed.

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                services: Guest service names to verify Running after restart
                processes: Guest process names to verify present after restart
                timeout_s: Overall deadline in seconds
                interval_s: Poll interval in seconds
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries

            Returns: {ok, vm_name, ps_direct, services, processes, failures, checked_at}.
            """
            return _run_guest_tool(
                "hyperv_wait_guest_recovery", vm_name, "read",
                diagnostics.wait_guest_recovery, _cfg(), vm_name,
                services, processes, timeout_s=timeout_s, interval_s=interval_s,
                vm_id=vm_id, cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
            )

        @mcp.tool()
        def hyperv_relay_start(
            vm_name: str = "", guest_port: int = 0, host_port: int = 0,
            username: str = "", password: str = "",
            vm_id: str = "",
            kind: str = "http",
            lease_id: str = "", fencing_token: int = 0,
        ) -> dict:
            """Start a loopback-only host listener forwarding to the guest's
            127.0.0.1:guest_port — reach guest-local web endpoints and
            DevTools HTTP APIs with no dependence on guest network addresses.
            Policy: relay category.

            kind="http" (the default) forwards HTTP requests through a
            per-request PowerShell Direct leg and carries the per-relay secret
            as a URL path prefix. kind="tcp" (issue #135) carries raw bytes in
            both directions over a Hyper-V socket with no PowerShell process
            in the data path: no secret, no idle timeout, TCP keepalive on.
            A tcp relay is refused when a remote Hyper-V host is configured
            and when the VM's helper does not advertise the `stream`
            capability (run hyperv_ui_helper_provision on one that does).

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                guest_port: Guest-local port to relay to (loopback)
                host_port: Host-side loopback listener port
                kind: Relay kind - "http" (the default) forwards HTTP requests
                      through a per-request PowerShell Direct leg; "tcp" carries
                      raw bytes in both directions over a Hyper-V socket with no
                      PowerShell process in the data path
                username: Inline guest username (requires allow_inline_credentials=true)
                password: Inline guest password (requires allow_inline_credentials=true)
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id

            Returns: {ok, relay_id, url, host_port, ...}. The url is a
            capability URL embedding the relay's per-relay secret (the only
            place the secret is returned); requests without it get 401.
            """
            return _run_guest_tool(
                "hyperv_relay_start", vm_name, "relay",
                relay.relay_start, _cfg(), vm_name, guest_port,
                host_port=host_port, vm_id=vm_id, kind=kind,
                cred_factory=lambda: _cred_args(_vm_key(vm_name, vm_id), username, password),
                owner=auditlog.current_agent_id(),
            )

        @mcp.tool()
        def hyperv_capture_evidence(
            vm_name: str = "", width: int = 1024, height: int = 768,
            save_path: str = "", ui_tree: bool = False,
            ui_tree_depth: int = 3, ui_tree_max_elements: int = 200,
            username: str = "", password: str = "",
            vm_id: str = "", format: str = "", quality: int | None = None,
            scale: float | None = None, crop: list[int] | None = None,
            if_changed_from: str = "",
        ) -> CallToolResult:
            """Capture console evidence in one call: screenshot paired with
            captured_at, vm_id, dimensions and frame hash, plus an optional
            bounded guest UI element tree (requires guest credentials; the
            screenshot alone does not). The metadata also carries the per-call
            timing breakdown (lock_wait_ms, ps_ms, ps_spawns, total_ms;
            guest-marker keys null unless a leg emitted a marker).

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                width:  requested screenshot width in pixels (160..4096)
                height: requested screenshot height in pixels (160..4096)
                save_path: optional host path to also write the PNG/encoded image
                ui_tree: also fetch a bounded guest UI element tree (needs credentials)
                ui_tree_depth: tree walk depth, clamped to 1..32
                ui_tree_max_elements: element cap, clamped to 1..500
                username: guest username for the UI-tree leg (or set HYPERV_GUEST_USERNAME)
                password: guest password for the UI-tree leg (or set HYPERV_GUEST_PASSWORD)
                format:  png (default), jpeg/jpg, or webp; an unsupported format
                         is refused as an invalid-input error
                quality: 1..100; applies to jpeg/webp only. An out-of-range value
                         is refused whatever the format, including png — png has
                         no quality axis, so an in-range value there is accepted
                         and has no effect
                scale:   downscale factor in (0, 1] applied after crop
                crop:    [left, top, right, bottom] in captured-frame pixels
                if_changed_from: a frame_hash from a previous capture, as 64
                         lowercase hex characters; when it equals the current
                         capture's hash the tool returns metadata only and skips
                         decode, encode, the file write AND the UI-tree leg
                         (meta["ui_tree"] then reports why it was skipped)

            Returns: [ImageContent, TextContent(metadata)] on success — the
            metadata alone when if_changed_from matches.
            """
            try:
                with _audit("hyperv_capture_evidence", vm_name, "read"):
                    cred = (
                        _cred_args(_vm_key(vm_name, vm_id), username, password)
                        if ui_tree else None
                    )
                    result = evidence.capture_evidence(
                        _cfg(), vm_name, width, height, save_path,
                        ui_tree=ui_tree, ui_tree_depth=ui_tree_depth,
                        ui_tree_max_elements=ui_tree_max_elements, cred=cred,
                        vm_id=vm_id, fmt=format, quality=quality, scale=scale,
                        crop=crop, if_changed_from=if_changed_from,
                    )
                    return errors.success_result(_image_meta_content(result))
            except UrlElicitationRequiredError:
                raise
            except Exception as exc:
                return errors.failure_result(errors.envelope(exc))

    else:

        @mcp.tool()
        def hyperv_diagnose_vm_access(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", timeout_ms: int = 90000, vm_id: str = ""
        ) -> dict:
            """One-call guest access diagnostic: host VM state, guest
            identity, current guest IPs, PowerShell Direct availability,
            sshd/WinRM service state, SSH/WinRM listeners, and findings
            naming the exact failure (e.g. SSH bound to obsolete guest IPs).
            Read-only (vm policy only). Credentials from environment only.

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                timeout_ms: Per-call timeout in milliseconds
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            Returns: {ok, vm_name, vm, ps_direct, guest, findings, checked_at}.
            """
            return _run_guest_tool(
                "hyperv_diagnose_vm_access", vm_name, "read",
                diagnostics.diagnose_vm_access, _cfg(), vm_name,
                timeout_ms=timeout_ms, vm_id=vm_id,
                cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )

        @mcp.tool()
        def hyperv_repair_guest_access(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", apply: bool = False, confirm: bool = False,
            vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
            intended_bindings: list[str] | None = None,
        ) -> dict:
            """Propose (dry run, default) or apply narrow guest access fixes:
            stale SSH ListenAddress bindings rewritten to the operator's
            intended_bindings (config backed up first; never a guessed
            replacement — absent/invalid/ambiguous intent leaves the rewrite
            decision_required and not attempted), starting stopped sshd/WinRM,
            enabling EXISTING disabled firewall allow rules (firewall repair
            may widen an existing disabled Any-port rule, disclosed in the
            plan text). Apply requires guest_repair=true AND confirm=true;
            every applied change is re-verified and reported with separate
            apply_outcome/observation/postcondition channels.
            Guest floor (distinct from the console tool family, whose
            host-console input works from firmware/WinPE with no guest OS
            running): repair needs a RUNNING guest reachable over
            PowerShell Direct — it cannot act on a stopped or pre-boot VM. Credentials
            from environment only.

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                apply: Propose only by default; pass true with confirm to apply repairs
                confirm: Must be true (the tool's destructive category + require_confirm)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
                intended_bindings: Operator intent for stale ListenAddress rewrites -
                    one address applied to every stale line, or one per line; absent,
                    invalid, or length-ambiguous intent leaves the rewrite
                    decision_required (never a guessed replacement)
            Returns: {ok, vm_name, applied, plan, changes, verification_findings[, backup_path]}.
            """
            return _run_guest_tool(
                "hyperv_repair_guest_access", vm_name, "guest_repair",
                repair.repair_guest_access, _cfg(), vm_name,
                apply=apply, confirm=confirm, vm_id=vm_id,
                intended_bindings=intended_bindings,
                cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )

        @mcp.tool()
        def hyperv_guest_job_start(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", command: str = "", args: list[str] | None = None,
            cwd: str = "", timeout_ms: int = 60000, vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
        ) -> dict:
            """Start a guest command as a managed job WITHOUT waiting.
            Returns a job_id plus the guest PID, the process start time used
            to identify it, and the output-file paths; poll with
            hyperv_guest_job_status, read with hyperv_guest_job_output, stop
            that process and its descendants with hyperv_guest_job_stop
            (descendants are killed even when the wrapper already exited).
            The wrapper records the observed outcome — a native exit code,
            or 1 for a failed cmdlet / command-not-found; caveat: a .ps1
            target whose final statement is a failed cmdlet without an
            explicit exit records the last code the script set (0 when it
            never set one), because PS 5.1 does not propagate a failed
            callee across the script boundary.
            Non-elevated (elevated start cannot capture output). Credentials from
            environment only.

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                command: The executable or shell command to run in the guest
                args: Argument list passed to the command
                cwd: Working directory for the guest command
                timeout_ms: Per-call timeout in milliseconds
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
            Returns: {ok, job_id, vm_name, pid, start_time_ticks, job_dir, out_path, err_path, exit_path, started_at}.
            """
            return _run_guest_tool(
                "hyperv_guest_job_start", vm_name, "exec",
                guestjobs.job_start, _cfg(), vm_name, command, args, cwd,
                timeout_ms=timeout_ms, vm_id=vm_id,
                cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
                owner=auditlog.current_agent_id(),
            )

        @mcp.tool()
        def hyperv_wait_guest_recovery(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", services: list[str] | None = None,
            processes: list[str] | None = None, timeout_s: int = 300,
            interval_s: int = 3, vm_id: str = "",
        detach: bool = False, idempotency_key: str = "",
        ) -> dict:
            """After a restart, wait (bounded) for PowerShell Direct to
            answer, then verify each named service is Running and each named
            process exists; reports per-item results and what failed.
            Credentials from environment only.

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                services: Guest service names to verify Running after restart
                processes: Guest process names to verify present after restart
                timeout_s: Overall deadline in seconds
                interval_s: Poll interval in seconds
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries
            Returns: {ok, vm_name, ps_direct, services, processes, failures, checked_at}.
            """
            return _run_guest_tool(
                "hyperv_wait_guest_recovery", vm_name, "read",
                diagnostics.wait_guest_recovery, _cfg(), vm_name,
                services, processes, timeout_s=timeout_s, interval_s=interval_s,
                vm_id=vm_id, cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
            )

        @mcp.tool()
        def hyperv_relay_start(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", guest_port: int = 0, host_port: int = 0,
            vm_id: str = "",
            kind: str = "http",
            lease_id: str = "", fencing_token: int = 0,
        ) -> dict:
            """Start a loopback-only host listener forwarding to the guest's
            127.0.0.1:guest_port — reach guest-local web endpoints and
            DevTools HTTP APIs with no dependence on guest network addresses.
            Policy: relay category. Credentials from environment only.

            kind="http" (the default) forwards HTTP requests through a
            per-request PowerShell Direct leg and carries the per-relay secret
            as a URL path prefix. kind="tcp" (issue #135) carries raw bytes in
            both directions over a Hyper-V socket with no PowerShell process
            in the data path: no secret, no idle timeout, TCP keepalive on.
            A tcp relay is refused when a remote Hyper-V host is configured
            and when the VM's helper does not advertise the `stream`
            capability (run hyperv_ui_helper_provision on one that does).

            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given


            Args:
                vm_name: Name of the VM (must match allowed_vm_patterns)
                guest_port: Guest-local port to relay to (loopback)
                host_port: Host-side loopback listener port
                kind: Relay kind - "http" (the default) forwards HTTP requests
                      through a per-request PowerShell Direct leg; "tcp" carries
                      raw bytes in both directions over a Hyper-V socket with no
                      PowerShell process in the data path
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Optional lease citation - the lease gate runs before the body
                fencing_token: The lease's fencing token, with lease_id
            Returns: {ok, relay_id, url, host_port, ...}. The url is a
            capability URL embedding the relay's per-relay secret (the only
            place the secret is returned); requests without it get 401.
            """
            return _run_guest_tool(
                "hyperv_relay_start", vm_name, "relay",
                relay.relay_start, _cfg(), vm_name, guest_port,
                host_port=host_port, vm_id=vm_id, kind=kind,
                cred_factory=lambda: credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id)),
                owner=auditlog.current_agent_id(),
            )

        @mcp.tool()
        def hyperv_capture_evidence(  # type: ignore[misc]  # dual registration — see _register_tools
            vm_name: str = "", width: int = 1024, height: int = 768,
            save_path: str = "", ui_tree: bool = False,
            ui_tree_depth: int = 3, ui_tree_max_elements: int = 200,
            vm_id: str = "", format: str = "", quality: int | None = None,
            scale: float | None = None, crop: list[int] | None = None,
            if_changed_from: str = "",
        ) -> CallToolResult:
            """Capture console evidence in one call: screenshot paired with
            captured_at, vm_id, dimensions and frame hash, plus an optional
            bounded guest UI element tree (requires guest credentials; the
            screenshot alone does not). Credentials from environment only.
            The metadata also carries the per-call timing breakdown
            (lock_wait_ms, ps_ms, ps_spawns, total_ms; guest-marker keys null
            unless a leg emitted a marker).

            Args:
                vm_name: Name of the VM
                vm_id:   Optional VM GUID; exactly one of vm_name/vm_id must be given
                width:  requested screenshot width in pixels (160..4096)
                height: requested screenshot height in pixels (160..4096)
                save_path: optional host path to also write the encoded image
                ui_tree: also fetch a bounded guest UI element tree (needs credentials)
                ui_tree_depth: tree walk depth, clamped to 1..32
                ui_tree_max_elements: element cap, clamped to 1..500
                format:  png (default), jpeg/jpg, or webp; an unsupported format
                         is refused as an invalid-input error
                quality: 1..100; applies to jpeg/webp only. An out-of-range value
                         is refused whatever the format, including png — png has
                         no quality axis, so an in-range value there is accepted
                         and has no effect
                scale:   downscale factor in (0, 1] applied after crop
                crop:    [left, top, right, bottom] in captured-frame pixels
                if_changed_from: a frame_hash from a previous capture, as 64
                         lowercase hex characters; when it equals the current
                         capture's hash the tool returns metadata only and skips
                         decode, encode, the file write AND the UI-tree leg
                         (meta["ui_tree"] then reports why it was skipped)

            Returns: [ImageContent, TextContent(metadata)] on success — the
            metadata alone when if_changed_from matches.
            """
            try:
                with _audit("hyperv_capture_evidence", vm_name, "read"):
                    cred = (
                        credentials.resolve_guest(vm_name=_vm_key(vm_name, vm_id))
                        if ui_tree else None
                    )
                    result = evidence.capture_evidence(
                        _cfg(), vm_name, width, height, save_path,
                        ui_tree=ui_tree, ui_tree_depth=ui_tree_depth,
                        ui_tree_max_elements=ui_tree_max_elements, cred=cred,
                        vm_id=vm_id, fmt=format, quality=quality, scale=scale,
                        crop=crop, if_changed_from=if_changed_from,
                    )
                    return errors.success_result(_image_meta_content(result))
            except UrlElicitationRequiredError:
                raise
            except Exception as exc:
                return errors.failure_result(errors.envelope(exc))

    @mcp.tool()
    def hyperv_guest_job_status(job_id: str) -> dict:
        """Report a managed guest job: running / exited (with exit code) /
        exiting / stopped (`exiting` is not terminal: if the guest wrapper
        died before writing its exit-code file, status stays `exiting`
        until hyperv_guest_job_stop is called). A live process is only
        reported `running` when its start time still matches the one
        recorded at start (PID reuse falls through to exited/exiting).
        Addresses the host-side job registry (credentials
        were stored at start time).


        Args:
            job_id: Job id returned by job_start
        Returns: {ok, job_id, pid, status[, exit_code, process_name]}.
        """
        return _run_guest_tool(
            "hyperv_guest_job_status", "", "exec",
            guestjobs.job_status, _cfg(), job_id,
            owner=auditlog.current_agent_id(),
            audit_job_id=job_id,
            # PRR-007: lazy — the store read happens inside the envelope, is
            # owner-filtered, and never runs for a local registry hit.
            audit_vm_name=lambda: guestjobs.peek_vm_name(
                job_id, _cfg(), owner=auditlog.current_agent_id()),
        )

    @mcp.tool()
    def hyperv_guest_job_output(job_id: str, tail_bytes: int = 65536) -> dict:
        """Read the captured stdout/stderr of a managed guest job, bounded to
        the last tail_bytes per stream. Encoding is BOM-sniffed from the
        stream head (PS 5.1 redirection may write UTF-16LE) and reported.


        Args:
            job_id: Job id returned by job_start
            tail_bytes: Read the last N bytes of each stream
        Returns: {ok, job_id, pid, tail_bytes, stdout, stderr, *_truncated, *_encoding, *_size}.
        """
        return _run_guest_tool(
            "hyperv_guest_job_output", "", "exec",
            guestjobs.job_output, _cfg(), job_id, tail_bytes=tail_bytes,
            owner=auditlog.current_agent_id(),
            audit_job_id=job_id,
            audit_vm_name=lambda: guestjobs.peek_vm_name(
                job_id, _cfg(), owner=auditlog.current_agent_id()),
        )

    @mcp.tool()
    def hyperv_guest_job_stop(job_id: str, lease_id: str = "", fencing_token: int = 0) -> dict:
        """Stop the guest process of a managed job and all of its descendants,
        then report what was observed. Descendants are enumerated and killed
        EVEN when the wrapper has already exited (an orphaned child keeps
        the dead recorded PID as its Win32_Process parent, so the walk still
        finds it); `stopped` is true only when no member of the recorded
        tree was observed alive afterward. The guest temp directory is
        removed and the stored credentials released only when nothing
        survived; otherwise the job stays stoppable for a retry
        (ok: false, stopped: false, alive_pids lists the survivors, and the
        retry re-walks and re-kills whatever survived). The result carries
        the same key set on every path; a transport failure adds
        error/error_class with stopped: false. `pid_reused: true`
        means the recorded process was already gone and the PID now belongs
        to an unrelated process, which is never killed (an unreadable
        start time is an unknown, not a mismatch — nothing is killed and
        pid_reused stays false).


        Args:
            job_id: Job id returned by job_start
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, job_id, pid, stopped, alive_pids, job_dir_removed, pid_reused}.
        """
        return _run_guest_tool(
            "hyperv_guest_job_stop", "", "exec",
            guestjobs.job_stop, _cfg(), job_id,
            owner=auditlog.current_agent_id(),
            audit_job_id=job_id,
            audit_vm_name=lambda: guestjobs.peek_vm_name(
                job_id, _cfg(), owner=auditlog.current_agent_id()),
        )

    @mcp.tool()
    def hyperv_relay_status(relay_id: str = "") -> dict:
        """List relays (or one) with liveness, request counters and latency.


        Args:
            relay_id: Relay id returned by relay_start
        Returns: {ok, relays: [{relay_id, url, counters, stopped, latency,
        ...}]}. `latency` is always present and reports the guest leg's
        duration for every COMPLETED request as {cap, samples, p50_ms,
        p95_ms, p99_ms}; each percentile is null until a request has been
        recorded, so "nothing recorded yet" reads differently from
        "requests were instantaneous".
        """
        return _run_guest_tool(
            "hyperv_relay_status", "", "relay",
            relay.relay_status, _cfg(), relay_id,
            owner=auditlog.current_agent_id(),
            audit_relay_id=relay_id,
            audit_vm_name=(
                lambda: relay.peek_vm_name(
                    relay_id, _cfg(), owner=auditlog.current_agent_id())
                if relay_id else ""
            ),
        )

    @mcp.tool()
    def hyperv_relay_stop(relay_id: str, lease_id: str = "", fencing_token: int = 0) -> dict:
        """Stop a relay: close the loopback listener and release the stored
        credentials.


        Args:
            relay_id: Relay id returned by relay_start
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, relay_id, host_port, stopped}.
        """
        return _run_guest_tool(
            "hyperv_relay_stop", "", "relay",
            relay.relay_stop, _cfg(), relay_id,
            owner=auditlog.current_agent_id(),
            audit_relay_id=relay_id,
            audit_vm_name=lambda: relay.peek_vm_name(
                relay_id, _cfg(), owner=auditlog.current_agent_id()),
        )

    # ---- issue #127: the CDP channel over a tcp relay --------------------
    #
    # All four address a relay by the id relay_start returned, take no guest
    # credential (the byte-stream relay carries none) and are gated by the
    # `relay` category — the same gate hyperv_relay_start runs under. They
    # ride the relay's loopback listener, so there is no PowerShell process
    # anywhere in the data path.

    @mcp.tool()
    def hyperv_cdp_targets(relay_id: str) -> dict:
        """List the DevTools targets of the application behind a tcp relay.

        Discovery only: the tools never create a target and never close one
        (`Target.createTarget` is unsupported in Electron, `Browser.close`
        would quit the attached application).

        Args:
            relay_id: Relay id returned by relay_start (kind="tcp")
        Returns: {ok, relay_id, targets: [{id, type, title, url,
        webSocketDebuggerUrl}]}. The webSocketDebuggerUrl is rewritten to the
        relay's own loopback listener, so it is dialable from the host.
        """
        return _run_guest_tool(
            "hyperv_cdp_targets", "", "relay",
            cdp.targets, _cfg(), relay_id,
            owner=auditlog.current_agent_id(),
            audit_relay_id=relay_id,
            audit_vm_name=lambda: relay.peek_vm_name(
                relay_id, _cfg(), owner=auditlog.current_agent_id()),
        )

    @mcp.tool()
    def hyperv_cdp_eval(relay_id: str, target_id: str, expression: str,
                        lease_id: str = "", fencing_token: int = 0) -> dict:
        """Evaluate one JavaScript expression in a DevTools target.

        Lease-gated (guest_exec scope): this runs application code inside the
        guest, the same class of operation as hyperv_guest_run_ps.

        Args:
            relay_id: Relay id returned by relay_start (kind="tcp")
            target_id: Target id from hyperv_cdp_targets
            expression: The expression to evaluate
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, relay_id, target_id, value, truncated}. A value over
        the 1 MiB documented cap comes back shortened with truncated=true.
        """
        return _run_guest_tool(
            "hyperv_cdp_eval", "", "relay",
            cdp.evaluate, _cfg(), relay_id, target_id, expression,
            owner=auditlog.current_agent_id(),
            audit_relay_id=relay_id,
            audit_vm_name=lambda: relay.peek_vm_name(
                relay_id, _cfg(), owner=auditlog.current_agent_id()),
        )

    @mcp.tool()
    def hyperv_cdp_input(relay_id: str, target_id: str,
                         x: float | None = None, y: float | None = None,
                         ref: str = "",
                         lease_id: str = "", fencing_token: int = 0) -> dict:
        """Dispatch a trusted click in a DevTools target.

        Lease-gated (console scope): this dispatches real mouse events into
        the guest, the same class of operation as hyperv_ui_act.

        Either CSS-pixel coordinates, or the `ref` of a node from
        hyperv_cdp_snapshot — a ref click scrolls the node into view, reads
        its content box and clicks the centre, so the caller supplies no
        coordinates. A ref that does not resolve in the target's LIVE
        accessibility tree is refused with error_class "stale_ref" and
        dispatches nothing.

        Args:
            relay_id: Relay id returned by relay_start (kind="tcp")
            target_id: Target id from hyperv_cdp_targets
            x: Click X in CSS pixels (coordinate click)
            y: Click Y in CSS pixels (coordinate click)
            ref: Snapshot node ref (ref click; x/y are ignored)
            lease_id: Optional lease citation - the lease gate runs before the body
            fencing_token: The lease's fencing token, with lease_id
        Returns: {ok, relay_id, target_id, x, y} — the coordinates the
        click landed on, plus `ref` on a ref click.
        """
        return _run_guest_tool(
            "hyperv_cdp_input", "", "relay",
            cdp.input_event, _cfg(), relay_id, target_id, x, y, ref,
            owner=auditlog.current_agent_id(),
            audit_relay_id=relay_id,
            audit_vm_name=lambda: relay.peek_vm_name(
                relay_id, _cfg(), owner=auditlog.current_agent_id()),
        )

    @mcp.tool()
    def hyperv_cdp_snapshot(relay_id: str, target_id: str) -> dict:
        """One accessibility snapshot of a DevTools target.

        Args:
            relay_id: Relay id returned by relay_start (kind="tcp")
            target_id: Target id from hyperv_cdp_targets
        Returns: {ok, nodes: [{ref, role, name, backendDOMNodeId,
        properties}], lines: [str]} — one compact text line per node carrying
        its role, name and state. The refs are the addresses
        hyperv_cdp_input(ref=...) accepts until the next snapshot.
        """
        return _run_guest_tool(
            "hyperv_cdp_snapshot", "", "relay",
            cdp.snapshot, _cfg(), relay_id, target_id,
            owner=auditlog.current_agent_id(),
            audit_relay_id=relay_id,
            audit_vm_name=lambda: relay.peek_vm_name(
                relay_id, _cfg(), owner=auditlog.current_agent_id()),
        )

    # ---- issue #160: the dedicated VM allocation surface ------------------
    def _alloc_store(cfg):
        import os

        from hyperv_mcp import allocator
        db = statestore.resolve_state_db_path(cfg)
        # Process-singleton per path so admission is serialized across MCP calls.
        return allocator.get_store(
            os.path.join(os.path.dirname(db), "vm-allocations.db"))

    def _alloc_err(exc: Exception):
        # Deliver the failure through the shared envelope so is_error is set at
        # the protocol level and the class comes from errors.classify (policy
        # for PolicyDenied, invalid for AllocatorError), not a bare ok:false dict.
        return errors.failure_result(errors.envelope(exc))

    @mcp.tool()
    def hyperv_alloc_acquire(vm_key: str, quota: int = 1, ttl_s: int = 300) -> dict:
        """Acquire a dedicated Windows VM allocation for the calling agent.

        A dedicated allocation is a quota'd, owner-bound, generation-stamped
        reservation of a warm VM slot. Ownership is the authenticated client_id.
        Returns alloc_id, generation and state.

        Args:
            vm_key: Resource identity of the VM slot to reserve
            quota: Number of concurrent slots reserved for this owner
            ttl_s: Allocation time-to-live in seconds before expiry
        """
        try:
            cfg = _cfg()
            policy.vm_allowed(cfg, vm_key)
            store = _alloc_store(cfg)
            a = store.acquire(vm_key=vm_key, owner=auditlog.current_agent_id() or "",
                              quota=quota, ttl_s=ttl_s)
            return {"ok": True, "alloc_id": a.alloc_id, "generation": a.generation,
                    "state": a.state}
        except Exception as exc:
            return _alloc_err(exc)

    @mcp.tool()
    def hyperv_alloc_renew(alloc_id: str, ttl_s: int = 300) -> dict:
        """Renew the calling agent's dedicated allocation.

        Args:
            alloc_id: Allocation id returned by hyperv_alloc_acquire
            ttl_s: New time-to-live in seconds after renewal
        """
        try:
            cfg = _cfg()
            store = _alloc_store(cfg)
            store.renew(alloc_id, auditlog.current_agent_id() or "", ttl_s)
            return {"ok": True}
        except Exception as exc:
            return _alloc_err(exc)

    @mcp.tool()
    def hyperv_alloc_reattach(alloc_id: str) -> dict:
        """Reattach the calling agent's dedicated allocation.

        Args:
            alloc_id: Allocation id returned by hyperv_alloc_acquire
        """
        try:
            cfg = _cfg()
            store = _alloc_store(cfg)
            a = store.reattach(alloc_id, auditlog.current_agent_id() or "")
            return {"ok": True, "alloc_id": a.alloc_id, "generation": a.generation,
                    "state": a.state}
        except Exception as exc:
            return _alloc_err(exc)

    @mcp.tool()
    def hyperv_alloc_release(alloc_id: str) -> dict:
        """Release the calling agent's dedicated allocation.

        Args:
            alloc_id: Allocation id returned by hyperv_alloc_acquire
        """
        try:
            cfg = _cfg()
            store = _alloc_store(cfg)
            store.release(alloc_id, auditlog.current_agent_id() or "")
            return {"ok": True}
        except Exception as exc:
            return _alloc_err(exc)

    @mcp.tool()
    def hyperv_alloc_quarantine(alloc_id: str, reason: str = "") -> dict:
        """Quarantine the calling agent's dedicated allocation (unknown effect).

        Args:
            alloc_id: Allocation id returned by hyperv_alloc_acquire
            reason: Why the allocation is quarantined (unknown effect, etc.)
        """
        try:
            cfg = _cfg()
            store = _alloc_store(cfg)
            store.quarantine(alloc_id, auditlog.current_agent_id() or "", reason)
            return {"ok": True}
        except Exception as exc:
            return _alloc_err(exc)

    # ---- issue #23: the lease surface -------------------------------------
    @mcp.tool()
    def hyperv_lease_acquire(
        vm_name: str = "", vm_id: str = "", scopes: list[str] | None = None,
        ttl_s: int = 0,
    ) -> dict:
        """Acquire a lease on a VM for the calling agent.

        A lease is a multi-call exclusion: while you hold it, another agent's
        mutating tool call on the same VM is refused with the holder named.
        Scopes: lifecycle (exclusive against everything), guest_exec,
        transfer, console. Returns lease_id and fencing_token -- pass BOTH on
        every subsequent mutating call. The lease expires ttl_s seconds after
        its last renew (0 or omitted = the configured default, 300; max 3600)
        and is renewed by hyperv_lease_renew. For a VM that does not exist yet
        (hyperv_vm_create workflow) the lease keys on the raw NAME and does not
        follow a rename. Release it with hyperv_lease_release when done.


        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
            scopes: Lease scopes to acquire (e.g. lifecycle, guest_exec, transfer)
            ttl_s: Lease time-to-live in seconds"""
        wanted = list(scopes or [])
        if not vm_name and not vm_id:
            raise ValueError("vm_name or vm_id is required")
        if not wanted:
            raise ValueError("scopes is required (at least one of: "
                             + ", ".join(leases.SCOPES) + ")")
        with _audit("hyperv_lease_acquire", vm_name, "lease") as _lease_op:
            # PolicyDenied propagates unchanged (deny-all must stay "policy").
            # Only a RESOLUTION failure -- the VM does not exist yet -- falls
            # back to the name namespace, because hyperv_vm_create must be
            # leasable before the VM exists. PolicyDenied is a RuntimeError
            # subclass, so it is caught and re-raised FIRST, unconditionally
            # (round-2 B3: the naive widening was a policy bypass).
            try:
                ref = vmident.resolve(_cfg(), vm_name=vm_name, vm_id=vm_id)
            except policy.PolicyDenied:
                raise
            except Exception:
                if vm_id:
                    raise
                # Review PRR-001: resolve can fail BEFORE the policy check
                # (vmident validates the name string first), so the fallback
                # must run the full screen itself -- checked-caller-name then
                # vm_allowed -- or a deny-all host minted lease rows for an
                # unvalidated caller-supplied string. Review PRR-008: the
                # lease keys on the RAW name (no prefix) so it matches the
                # call row hyperv_vm_create's vm_lock writes.
                name_ref = str(vm_name or "")
                vmident.checked_caller_name(name_ref)
                policy.vm_allowed(_cfg(), name_ref)
                ref = vmident.VMRef(id=name_ref, name=name_ref)
            granted = leases.acquire(
                _cfg(), ref.id, wanted, auditlog.current_agent_id(),
                ttl_s=(ttl_s or None),
                vm_name=ref.name,
            )
            # Review PRR-012: correlate the audit row with a 16-hex prefix —
            # never the full handle.
            _lease_op.lease_ref = granted[0].lease_id[:16]
            return {
                "ok": True,
                "vm_id": ref.id,
                "vm_name": ref.name,
                "lease_id": granted[0].lease_id,
                "fencing_token": granted[0].fencing_token,
                "scopes": [g.scope for g in granted],
                "expires_at": granted[0].expires_at,
                "ttl_s": granted[0].ttl_s,
                "leases": [g.as_dict(reveal=True) for g in granted],
            }

    @mcp.tool()
    def hyperv_network_fault_apply(
        backend_id: str, desired: dict, vm_name: str = "", vm_id: str = "",
        confirm: bool = False, acknowledge: bool = False, ttl_s: int = 0,
        lease_id: str = "", fencing_token: int = 0, detach: bool = False,
        idempotency_key: str = "",
    ) -> dict:
        """Apply one operator-manifest network fault profile.

        Args:
            backend_id: Registered bounded backend identifier.
            desired: Closed backend profile object; endpoints and filters are operator-owned.
            vm_name: Name of the VM, when the backend path is VM-scoped.
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given.
            confirm: Required explicit confirmation for this destructive change.
            acknowledge: Acknowledge takeover of an occupied shared path.
            ttl_s: Optional profile lifetime in seconds; zero uses the configured default.
            lease_id: Optional lease citation; a supplied citation is authorized in the body.
            fencing_token: Fencing token paired with a supplied lease_id.
            detach: Request detached execution when supported by the controller.
            idempotency_key: Optional detached-operation retry key.
        """
        del detach, idempotency_key
        cfg = _cfg()
        policy.require_destructive(
            cfg, networkfault.CATEGORY, confirm, "apply network fault profile")
        service = _NETWORK_FAULT_SERVICE
        backends = getattr(service, "backends", None)
        backend = backends.get(backend_id) if backends is not None else None
        path_kind = getattr(backend, "path_kind", "vm") if backend is not None else "vm"
        if backend is not None and path_kind == "vm" and bool(vm_name) == bool(vm_id):
            raise networkfault.NetworkFaultInvalid(
                "exactly one of vm_name or vm_id is required for a VM-scoped backend",
                reason="invalid_target",
            )
        ref = vmident.resolve(cfg, vm_name=vm_name, vm_id=vm_id) if vm_id or vm_name else vmident.VMRef(id="", name="")
        if ref.id:
            policy.vm_allowed(cfg, ref.name)
        owner = auditlog.current_agent_id() or ""
        if lease_id:
            lease_vm = ref.id
            if path_kind == "guest":
                template = getattr(backend, "templates", {}).get(desired.get("template_id"), {})
                lease_vm = str(getattr(template, "guest_id", "") or "")
            leases.authorize(
                cfg, lease_id, int(fencing_token), auditlog.current_agent_id(), "network_fault",
                vm_hint=lease_vm, vm_name_hint=ref.name if lease_vm else "",
            )
        request = networkfault.FaultRequest(
            backend_id=backend_id, vm_key=ref.id, owner=owner,
            desired=desired, confirm=confirm, acknowledge=acknowledge, ttl_s=ttl_s or None,
        )
        with _audit("hyperv_network_fault_apply", ref.name, "network_fault",
                    lease_ref=lease_id[:16] if lease_id else None) as op:
            profile = service.apply(request)
            op.result = {
                "backend_id": profile.backend_id, "path_key": profile.path_key,
                "generation": profile.generation, "state": profile.state,
            }
            return {"ok": True, **dataclasses.asdict(profile)}

    @mcp.tool()
    def hyperv_network_fault_status(backend_id: str = "", vm_name: str = "", vm_id: str = "") -> dict:
        """Read durable network-fault profile status without a mutation gate.

        Args:
            backend_id: Optional backend identifier filter.
            vm_name: Optional VM name filter.
            vm_id: Optional VM GUID filter.
        """
        cfg = _cfg()
        vm_key = ""
        if vm_id or vm_name:
            ref = vmident.resolve(cfg, vm_name=vm_name, vm_id=vm_id)
            policy.vm_allowed(cfg, ref.name)
            vm_key = ref.id
        profiles = _NETWORK_FAULT_SERVICE.status(backend_id=backend_id, vm_key=vm_key)
        if not vm_key and not cfg.unrestricted:
            # Unfiltered enumeration drops guest/path-keyed rows with no VM key;
            # they cannot be safely attributed to a policy-visible VM.
            visible_profiles = []
            for profile in profiles:
                if not profile.vm_key:
                    continue
                try:
                    ref = vmident.resolve(cfg, vm_id=profile.vm_key)
                    policy.vm_allowed(cfg, ref.name)
                except Exception:
                    # Stored keys are often GUIDs, while policy is name-based.
                    # Resolution failure must not expose a restricted row.
                    continue
                visible_profiles.append(profile)
            profiles = visible_profiles
        return {"ok": True, "profiles": [dataclasses.asdict(p) for p in profiles]}

    @mcp.tool()
    def hyperv_network_fault_clear(
        backend_id: str, path_key: str, generation: int, confirm: bool = False,
        lease_id: str = "", fencing_token: int = 0, detach: bool = False,
        idempotency_key: str = "",
    ) -> dict:
        """Clear the caller-owned network-fault generation on one path.

        Args:
            backend_id: Backend that owns the profile path.
            path_key: Durable operator-derived path identifier returned by apply.
            generation: Profile generation returned by apply; stale generations are refused.
            confirm: Required explicit confirmation for removal of the fault profile.
            lease_id: Optional lease citation; a supplied citation is authorized in the body.
            fencing_token: Fencing token paired with a supplied lease_id.
            detach: Request detached execution when supported by the controller.
            idempotency_key: Optional detached-operation retry key.
        """
        del detach, idempotency_key
        cfg = _cfg()
        owner = auditlog.current_agent_id() or ""
        if lease_id:
            profile = next((
                item for item in _NETWORK_FAULT_SERVICE.status(backend_id=backend_id)
                if item.path_key == path_key
            ), None)
            target_vm = profile.vm_key if profile is not None else ""
            if not target_vm and ":guest:" in path_key:
                target_vm = path_key.split(":guest:", 1)[1].split(":", 1)[0]
            if not target_vm:
                target_vm = path_key.split(":vm:", 1)[1].split(":", 1)[0] if ":vm:" in path_key else ""
            if not target_vm:
                lease_rows = leases.owned_rows(cfg, lease_id, auditlog.current_agent_id())
                target_vm = lease_rows[0].vm_key if lease_rows else ""
            leases.authorize(
                cfg, lease_id, int(fencing_token), auditlog.current_agent_id(), "network_fault",
                vm_hint=target_vm,
            )
        with _audit("hyperv_network_fault_clear", "", "network_fault",
                    lease_ref=lease_id[:16] if lease_id else None) as op:
            # The service repeats this gate for direct API callers. Keeping the
            # tool boundary explicit makes refusal happen inside the audit
            # context, before profile lookup or lease acquisition.
            policy.require_destructive(
                cfg, networkfault.CATEGORY, confirm, "clear network fault profile")
            profile = _NETWORK_FAULT_SERVICE.clear(
                backend_id=backend_id, path_key=path_key,
                owner=owner, generation=generation, confirm=confirm,
            )
            op.result = {
                "backend_id": profile.backend_id, "path_key": profile.path_key,
                "generation": profile.generation, "state": profile.state,
            }
            return {"ok": True, **dataclasses.asdict(profile)}

    def _owned_lease_or_invalid(lease_id: str) -> list:
        """The caller's own live lease rows, or raise ValueError -> "invalid".

        Owner-scoped ON PURPOSE (round-2 B6): under deny-all, an arbitrary
        lease_id finds no row this caller owns and is refused "unknown lease"
        as "invalid" -- never "lease_unknown", which would leak that the id
        exists and would break the deny-all census's class contract. The
        lease's VM is also policy-checked, so a lease on a VM this caller may
        not even see is refused "policy".
        """
        cfg = _cfg()
        agent = auditlog.current_agent_id()
        rows = leases.owned_rows(cfg, lease_id, agent)
        policy.vm_allowed(cfg, rows[0].vm_name or rows[0].vm_key)
        return rows

    @mcp.tool()
    def hyperv_lease_renew(lease_id: str) -> dict:
        """Renew a lease you hold: pushes its expiry to now + its own ttl.

        Call this periodically from a long workflow (a heartbeat) so the lease
        does not expire mid-flight and another agent takes the VM over. A
        lease whose TTL lapsed reports "lease_expired" and must be re-acquired.


        Args:
            lease_id: REQUIRED - the id of the lease being renewed"""
        with _audit("hyperv_lease_renew", "", "lease", lease_ref=str(lease_id)[:16]):
            _owned_lease_or_invalid(lease_id)
            renewed = leases.renew(_cfg(), lease_id, auditlog.current_agent_id())
            return {"ok": True, **renewed.as_dict(reveal=True)}

    @mcp.tool()
    def hyperv_lease_release(lease_id: str) -> dict:
        """Release a lease you hold, so other agents can use the VM again.

Args:
    lease_id: REQUIRED - the id of the lease being released"""
        with _audit("hyperv_lease_release", "", "lease", lease_ref=str(lease_id)[:16]):
            _owned_lease_or_invalid(lease_id)
            leases.release(_cfg(), lease_id, auditlog.current_agent_id())
            return {"ok": True, "released": True}

    @mcp.tool()
    def hyperv_lease_list(vm_name: str = "", vm_id: str = "") -> dict:
        """List the leases on a VM (or on every VM when neither argument is
        given). Holder, scopes and expiry are public; lease_id and
        fencing_token appear ONLY for leases the calling agent holds.

        Args:
            vm_name: Name of the VM (must match allowed_vm_patterns)
            vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given"""
        with _audit("hyperv_lease_list", vm_name, "lease"):
            cfg = _cfg()
            agent = auditlog.current_agent_id()
            if vm_id or vm_name:
                ref = vmident.resolve(_cfg(), vm_name=vm_name, vm_id=vm_id)
                rows = leases.list_leases(cfg, vm_id=ref.id)
            else:
                # Review PRR-011: the unaddressed enumeration is policy-
                # filtered per row, so a deny-all (or narrow-pattern) caller
                # cannot enumerate leases on VMs it may not even see. vm_allowed
                # is a pure config check -- no spawn.
                ref = None
                rows = [
                    row for row in leases.list_leases(cfg)
                    if row.holder_agent == agent
                    or _row_vm_allowed(cfg, row)
                ]
            return {
                "ok": True,
                "vm_id": ref.id if ref else "",
                "leases": [
                    row.as_dict(reveal=bool(agent is not None
                                            and row.holder_agent == agent))
                    for row in rows
                ],
            }

    # ---- issue #24: the durable-operation / event surface ------------------
    @mcp.tool()
    def hyperv_op_status(op_id: str) -> dict:
        """Report the status of one durable operation handle.

        Returns {ok, op_id, tool, status, error_class, poll_interval_ms, ...}.
        Statuses: working, completed, failed, cancelled (input_required is
        reserved). An op whose runner heartbeat lapsed reports failed with
        error_class "interrupted" and notes the VM-side outcome is unknown.
        Operation ids are scoped to the calling agent: another agent's (or an
        unknown) id answers exactly the same refusal.


        Args:
            op_id: Operation handle id returned by the starting tool"""
        with _audit("hyperv_op_status", "", "operations"):
            return operations.op_status(_cfg(), op_id, auditlog.current_agent_id() or "")

    @mcp.tool()
    def hyperv_op_result(op_id: str, cursor: str = "") -> dict:
        """Read one operation's stored result, cursor-paged.

        Returns {ok, op_id, status, chunk, done, next_cursor}. Pages are at
        most 64 KiB of the stored (redacted) result text; re-reading from an
        earlier cursor returns identical bytes, including after a server
        restart. Refuses while the op is still working.


        Args:
            op_id: Operation handle id returned by the starting tool
            cursor: Continuation cursor from a previous paged result"""
        with _audit("hyperv_op_result", "", "operations"):
            return operations.op_result(
                _cfg(), op_id, auditlog.current_agent_id() or "", cursor
            )

    @mcp.tool()
    def hyperv_op_cancel(op_id: str) -> dict:
        """Request cooperative cancellation of a working operation.

        Returns {ok, op_id, status, cancel_requested}. The runner honours the
        request at its next leg boundary; cancelling a terminal op is a no-op
        that reports its terminal status. Scoped to the calling agent like
        every op tool.


        Args:
            op_id: Operation handle id returned by the starting tool"""
        with _audit("hyperv_op_cancel", "", "operations"):
            return operations.op_cancel(_cfg(), op_id, auditlog.current_agent_id() or "")

    @mcp.tool()
    def hyperv_op_list(include_terminal: bool = False) -> dict:
        """List the calling agent's operation handles.

        Returns {ok, ops: [{op_id, status, tool, ...}]}. Only the caller's
        own ops are listed; pass include_terminal=true to see finished ones.


        Args:
            include_terminal: Also list finished operations"""
        with _audit("hyperv_op_list", "", "operations"):
            return operations.op_list(
                _cfg(), auditlog.current_agent_id() or "", include_terminal
            )

    @mcp.tool()
    def hyperv_events(after: str = "", limit: int = 100) -> dict:
        """Read the append-only event log from a cursor.

        Returns {ok, events: [{seq, ts, kind, ref_id, vm_id, data}],
        next_cursor}. Pass the next_cursor of a previous read as `after` to
        resume where you left off — across restarts too. A cursor older than
        the retention window answers {cursor_expired: true, oldest_cursor}.
        Events are scoped to the calling agent.


        Args:
            after: Resume cursor from a previous read
            limit: Maximum events to return"""
        with _audit("hyperv_events", "", "operations"):
            return operations.events_read(
                _cfg(), auditlog.current_agent_id() or "", after, limit
            )

    # ---- optional visual grounding backend (issue #46) --------------------
    #
    # Registered ONLY when the operator configured a grounder block. The
    # default tool surface is therefore UNCHANGED: the tool inventory, the
    # tool count and every schema pin keep their current meaning, and a
    # deployment that does not use the backend never sees these tools.
    if cfg.grounder is not None:

        @mcp.tool()
        def hyperv_console_locate(
            target: str, region: list[int] | None = None,
            vm_name: str = "", vm_id: str = "",
            detach: bool = False, idempotency_key: str = "",
        ) -> dict:
            """Locate a named target on the VM's console frame (issue #46).

            UI Automation can only reach screens that expose elements. This
            asks an EXTERNAL model where the target sits in a captured
            console frame - for screens UIA cannot reach at all (firmware,
            WinPE/MDT wizards, OOBE, the logon screen, UAC's secure
            desktop). The model is never hosted in-process: the endpoint is
            the operator's own OpenAI-compatible service.

            The answer is a BOUNDED SUGGESTION tied to one frame: it carries
            the frame identity it was derived from, and the status says
            whether a point was agreed ("located"), whether the model said
            the target is absent ("not_found" - a negative visual result),
            or whether the backend could not answer ("unavailable",
            "timeout", "low_confidence"). A locate NEVER dispatches input.

            Args:
                target: What to look for, in the model's own words ("the Next button")
                region: Optional [left, top, right, bottom] in frame space;
                        only that region is sent to the backend, and the
                        returned point maps back through the offset
                vm_name: VM name (must match allowed_vm_patterns)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries
            Returns: {ok, status, point, frame_point, agreement, frame, backend}"""
            return _run_grounding_tool(
                "hyperv_console_locate", vm_name, target, region, vm_id,
                confirm=None)

        @mcp.tool()
        def hyperv_console_click_target(
            target: str, confirm: bool = False,
            region: list[int] | None = None,
            vm_name: str = "", vm_id: str = "",
            lease_id: str = "", fencing_token: int = 0,
            detach: bool = False, idempotency_key: str = "",
        ) -> dict:
            """Locate a named target on the console and click it (issue #46).

            The composite action: capture the frame, ask the external model
            where the target sits, and click that point through the EXISTING
            console input path - carrying the observed frame hash so the
            click refuses a frame that has moved on. The click is ALWAYS
            confirmed explicitly (confirm=true), independently of the
            destructive policy's require_confirm switch: these are model-
            proposed coordinates, and a caller that did not ask for the click
            must never get one.

            A locate that did not agree on a point NEVER clicks.

            Args:
                target: What to click, in the model's own words
                confirm: Must be true - the click is never implicit
                region: Optional [left, top, right, bottom] in frame space;
                        only that region is sent to the backend
                vm_name: VM name (must match allowed_vm_patterns)
                vm_id: Optional VM GUID; exactly one of vm_name/vm_id must be given
                lease_id: Lease handle authorizing this call
                fencing_token: The lease's fencing token, with lease_id
                detach: Detach: report the accepted operation and finish in background
                idempotency_key: Optional caller-managed key for idempotent retries
            Returns: {ok, status, point, click, before_hash, after_hash, stop_reason, frame}"""
            return _run_grounding_tool(
                "hyperv_console_click_target", vm_name, target, region, vm_id,
                confirm=confirm)

    _harden_tools(mcp)
    # Issue #86: the docstring is the source of truth for parameter
    # descriptions. mcp 2.x builds each inputSchema from the signature alone,
    # so after registration every still-undescribed property is stamped with
    # the tool docstring's Args: text (never overwriting an existing
    # description). Runs here so BOTH registration variants are enriched by
    # construction; the suite-wide pin (C3) fails on any parameter missing
    # from its Args: block, so authoring gaps surface in CI.
    described = toolschema.apply_docstring_descriptions(
        list(getattr(getattr(mcp, "_tool_manager", None), "_tools", {}).values())
    )
    logemit.log_line(
        f"[hyperv-mcp] schema descriptions: {described} parameter(s) "
        "described from docstrings"
    )


# Issue #23: the mutating tools that accept (and require, where
# leases.required is on) a lease, mapped to the scope of VM activity each one
# belongs to. HAND-WRITTEN on purpose: deriving it from the audit categories
# over-includes hyperv_guest_read_file / hyperv_guest_list_dir, which are
# categorized "transfer" but mutate nothing. hyperv_guest_get is leased on the
# issue's own "guest put/get -> transfer" scope map although it writes only the
# host filesystem -- recorded, not silently corrected.
TOOL_SCOPES: dict[str, str] = {
    # lifecycle
    "hyperv_start_vm": "lifecycle", "hyperv_stop_vm": "lifecycle",
    "hyperv_reset_vm": "lifecycle", "hyperv_checkpoint_create": "lifecycle",
    "hyperv_checkpoint_restore": "lifecycle", "hyperv_checkpoint_remove": "lifecycle",
    "hyperv_configure_kdnet": "lifecycle", "hyperv_configure_kdcom": "lifecycle",
    "hyperv_vm_create": "lifecycle", "hyperv_vm_clone": "lifecycle",
    "hyperv_vm_remove": "lifecycle", "hyperv_vm_disk_add": "lifecycle",
    "hyperv_vm_media_attach": "lifecycle", "hyperv_vm_media_detach": "lifecycle",
    "hyperv_vm_network_set": "lifecycle",
    "hyperv_vm_firmware_set_boot_order": "lifecycle",
    "hyperv_vm_tpm_set": "lifecycle", "hyperv_vm_secureboot_set": "lifecycle",
    "hyperv_vm_set_resolution": "lifecycle",
    # guest_exec
    "hyperv_guest_start_interactive": "guest_exec",
    "hyperv_guest_run_ps": "guest_exec", "hyperv_guest_run": "guest_exec",
    "hyperv_victim_run": "guest_exec", "hyperv_victim_run_ps": "guest_exec",
    "hyperv_guest_job_start": "guest_exec", "hyperv_guest_job_stop": "guest_exec",
    "hyperv_relay_start": "guest_exec", "hyperv_relay_stop": "guest_exec",
    "hyperv_repair_guest_access": "guest_exec",
    # issue #127: the two MUTATING CDP tools are lease-gated like the other
    # guest-input family. `eval` runs application code (guest_exec, the
    # hyperv_guest_run_ps scope) and `input` dispatches real mouse events
    # (console, the hyperv_ui_act scope). `targets`/`snapshot` are reads and
    # stay unleased, exactly like hyperv_relay_status.
    "hyperv_cdp_eval": "guest_exec",
    "hyperv_cdp_input": "console",
    # transfer
    "hyperv_guest_put": "transfer", "hyperv_guest_get": "transfer",
    # console
    "hyperv_console_type_text": "console", "hyperv_console_press_key": "console",
    "hyperv_console_key_combo": "console", "hyperv_console_type_scancodes": "console",
    "hyperv_console_mouse_move": "console", "hyperv_console_click": "console",
    "hyperv_console_button": "console", "hyperv_console_scroll": "console",
    "hyperv_console_sequence": "console",
    "hyperv_console_unlock": "console",
    "hyperv_console_sequence_multi": "console",
    "hyperv_console_heartbeat": "console",
    "hyperv_ui_invoke": "console",
    "hyperv_ui_set_value": "console",
    "hyperv_ui_focus": "console",
    "hyperv_ui_act": "console",
    "hyperv_ui_helper_provision": "console",
    "hyperv_network_fault_apply": "network_fault",
    "hyperv_network_fault_clear": "network_fault",
}

# Issue #46: the scopes of the tools that exist only when the operator
# configured the grounding backend. They are kept OUT of TOOL_SCOPES because
# that map describes the DEFAULT tool surface, and the seam census asserts
# every entry there names a registered tool - a grounding tool is absent
# unless the block is configured. The scope is the same one the equivalent
# console tool carries, and BOTH consumers of the scope map (the pre-body
# lease gate and the vm_lock scope resolver) consult this table too, so an
# optional tool is excluded by a console lease exactly like the console tools
# it rides with.
OPTIONAL_TOOL_SCOPES: dict[str, str] = {
    "hyperv_console_click_target": "console",
}


def _tool_scope(name: str) -> str | None:
    """The lease scope of a tool - default surface or optional surface."""
    scope = TOOL_SCOPES.get(name)
    if scope is None:
        scope = OPTIONAL_TOOL_SCOPES.get(name)
    return scope


def _uia_prevalidate(tool: str, arguments: dict) -> None:
    """Server-path prevalidation for the hyperv_ui_* tools (issue #137 F4).

    Refuses invalid policy and invalid element arguments BEFORE the
    wrapper's VM-resolution leg and before any transport leg, so a
    refusal spawns no PowerShell at all. The checks MIRROR the uia
    layer's own gates by calling the same seams
    (``uia._ACTIONS`` / ``uia.validate_selector`` / ``uia._validate_ref``
    / ``uia._check_element_op``), so both layers stay identical: the
    server path just fires them earlier (by-id calls resolve the VM
    inside _run_ui_tool, which would otherwise spawn PowerShell before
    the verb's own validation runs).

    For hyperv_ui_act the policy gates run FIRST -- ui_input before the
    click-only console_input gate (the ordering the frozen checks pin
    via the refusal's category) -- then the closed action set, the
    exactly-one-address rule and the act value rules. For
    find/invoke/set_value/focus/wait_for: the selector scope set, the
    ref grammar and the exactly-one-address rule (wait_for's state
    predicate must be a non-empty dict when given). For
    snapshot/inspect: the selector scope set alone. session_state and
    helper_provision have nothing to prevalidate.

    Raises policy.PolicyDenied or ValueError; returns None when the
    call may proceed to resolution.
    """
    selector = arguments.get("selector")
    element_id = arguments.get("element_id") or None
    ref = arguments.get("ref") or None
    if tool == "hyperv_ui_act":
        cfg = _cfg()
        action = str(arguments.get("action") or "")
        # Policy BEFORE everything else, ui_input FIRST and the
        # click-only console_input gate second (issue #137's ordering pin).
        policy.require_category(cfg, "ui_input", f"act {action!r}")
        if action == "click":
            policy.require_category(cfg, "console_input", "act click")
        if action not in uia._ACTIONS:
            raise ValueError(
                f"unknown action: {action!r} (allowed: "
                f"{', '.join(sorted(uia._ACTIONS))})")
        ref_id = uia._validate_ref(ref) if ref else None
        uia._check_element_op(selector, element_id, ref_id)
        if selector is not None:
            uia.validate_selector(selector)
        value = arguments.get("value")
        if action == "set_value":
            if value is None:
                raise ValueError("act set_value requires value=")
        elif value is not None:
            raise ValueError("value= applies only to the set_value action")
        return
    if tool in ("hyperv_ui_find", "hyperv_ui_invoke",
                "hyperv_ui_set_value", "hyperv_ui_focus",
                "hyperv_ui_wait_for"):
        if selector is not None:
            uia.validate_selector(selector)
        ref_id = uia._validate_ref(ref) if ref else None
        uia._check_element_op(selector, element_id, ref_id)
        if tool == "hyperv_ui_wait_for":
            state = arguments.get("state")
            if state is not None and (not isinstance(state, dict)
                                      or not state):
                raise ValueError(
                    "state must be a non-empty mapping of element or "
                    "state properties to match")
        return
    if tool in ("hyperv_ui_snapshot", "hyperv_ui_inspect"):
        if selector is not None:
            uia.validate_selector(selector)
        return
    # hyperv_ui_session_state / hyperv_ui_helper_provision: nothing to
    # prevalidate before resolution.


def _uia_prevalidate_result(tool: str, arguments: dict) -> Any:
    """Run _uia_prevalidate for one wrapper call; None when it may proceed.

    A refusal is returned as the tool's failure envelope instead of
    raising out of the tool body (the MINOR-13 doctrine: gates answer,
    they never raise), so the server path behaves identically on every
    SDK generation and every refusal is one JSON envelope. The return is
    the wrappers' dual shape — None (proceed) or a CallToolResult — which
    is why the annotation is Any, matching the unannotated _run_ui_tool
    convention these wrappers already return alongside their `-> dict`.
    """
    try:
        _uia_prevalidate(tool, arguments)
    except (ValueError, policy.PolicyDenied) as exc:
        return errors.failure_result(errors.envelope(exc))
    return None


def _row_vm_allowed(cfg: Config, row) -> bool:
    """Whether a stored row's VM passes the caller's VM policy."""
    try:
        policy.vm_allowed(
            cfg, getattr(row, "vm_name", "") or getattr(row, "vm_id", "")
            or getattr(row, "vm_key", ""),
        )
        return True
    except policy.PolicyDenied:
        return False


#: issue #132/#133: tools that gate leases THEMSELVES (the multi-VM
#: coordinator authorizes every per-plan lease; the heartbeat authorizes
#: its bound lease). They keep their TOOL_SCOPES "console" entries so
#: vm_lock call rows stay console-scoped (PC3-1); _lease_gate bypasses
#: ONLY the generic single-hint lease decision for these names.
_SELF_GATED_TOOLS = frozenset({
    "hyperv_console_sequence_multi",
    "hyperv_console_heartbeat",
    "hyperv_network_fault_apply",
    "hyperv_network_fault_clear",
})


def _lease_gate(name: str, arguments: dict) -> tuple[dict | None, object | None]:
    """The pre-body lease check for a mutating tool (issue #23).

    Returns an ok:false envelope when the call is refused, else None. It reads
    the RAW arguments -- the parameters exist on the signatures so the SDK
    validates them and the schema advertises them; self-gated bodies authorize
    explicit citations or use their internal path lease.

    Order matters: a presented lease is authorized first (unknown / not-owned /
    expired / fenced / wrong scope / wrong VM); then the required-without-lease
    refusal; then the unleased path, which is a no-op whenever nobody else
    holds a lease on the VM -- the default state of a fresh deployment.
    """
    scope = _tool_scope(name)
    if scope is None:
        return None, None
    if name in _SELF_GATED_TOOLS:
        # These network-fault bodies authorize any explicitly presented lease;
        # omitted citations use the internal path lease, satisfying required mode.
        # Bypass only the generic single-hint logic, NOT the scope entry above.
        return None, None
    cfg = _cfg()
    agent = auditlog.current_agent_id()
    lease_id = str(arguments.get("lease_id") or "")
    raw_token = arguments.get("fencing_token") or 0
    try:
        token = int(raw_token)
    except (TypeError, ValueError):
        # MINOR-13: the gate returns an ENVELOPE, never raises. A malformed
        # fencing_token used to escape the guard as a raw ValueError (the
        # SDK validates types only after this gate runs).
        env = {
            "ok": False,
            "error": "fencing_token must be an integer",
            "error_class": "invalid",
        }
        return errors.enrich_failure(env), None
    vm_hint = str(arguments.get("vm_id") or "")
    vm_name = str(arguments.get("vm_name") or "")
    if not vm_name:
        # create/clone-style tools address a not-yet-existing VM by `name`
        # (issue #31): without this fallback the hint is empty, authorize
        # treats every lease row as matching, and assert_unleased checks
        # nothing — the degenerate gate vm_create has shipped with. Feeding
        # the name through vm_name keeps the policy pre-screen below in the
        # loop for these tools too (PRR-006 ordering).
        vm_name = str(arguments.get("name") or "")
    vm_name_hint = vm_name
    try:
        # Review PRR-006: policy runs BEFORE any lease logic, matching
        # vmident.resolve's own ordering (checked-caller-name then vm_allowed
        # on the caller-supplied name, both before any spawn). Both are pure
        # config checks -- no PowerShell. Without this, a policy-denied caller
        # presenting a lease id got `lease_unknown` instead of `policy` (an
        # existence oracle), which B1 confirmed by probe. A call that supplies
        # neither name nor id cannot be screened here; the body's own
        # resolution raises the authoritative invalid/policy error.
        if vm_name:
            try:
                vmident.checked_caller_name(vm_name)
            except ValueError as exc:
                # M10 (PR #112 review): the name fallback feeds create-style
                # `name` arguments through here; a blank/>260-char name must
                # get the audited invalid envelope, not an escaping raise.
                return {"ok": False, "error": str(exc), "error_class": "invalid"}, None
            policy.vm_allowed(cfg, vm_name)
        if lease_id:
            # A relay_id-addressed tool carries no vm_name/vm_id argument, so
            # the hints built from the arguments are empty. Authorizing with
            # empty hints makes `matches_hint` accept a lease on ANY VM — the
            # mutual exclusion issue #23 exists to provide would not cover
            # these tools at all. Resolve the relay's VM BEFORE authorizing so
            # the presented lease is bound to the VM the call actually touches.
            # The read is an indexed registry lookup (plus a store fallback for
            # the tool whose body also reads the store), never a spawn.
            if not vm_hint and not vm_name_hint and name in (
                "hyperv_guest_job_stop", "hyperv_relay_stop",
                "hyperv_cdp_eval", "hyperv_cdp_input",
            ):
                if name == "hyperv_guest_job_stop":
                    row_vm = guestjobs.peek_vm_id(
                        arguments.get("job_id") or "", cfg, owner=agent)
                elif name == "hyperv_relay_stop":
                    # relay_stop's body restores a relay the registry no longer
                    # holds (`_restore_relay`, which reads the durable store),
                    # so the gate must resolve the VM the same way or a lease on
                    # one VM authorizes stopping a persisted row for another.
                    # The owner-filtered read is correct HERE because the body's
                    # restore path uses strict owner equality: a relay another
                    # principal owns yields no hint and the body refuses it.
                    row_vm = relay.peek_vm_id(
                        arguments.get("relay_id") or "", cfg, owner=agent)
                else:
                    # The two CDP tools read the LIVE registry only, so the
                    # gate uses the same rule -- an owner-filtered read would
                    # return "" for a relay owned by another principal, and
                    # `matches_hint` treats an empty hint as "any VM", so a
                    # lease on VM-A would authorize a call into VM-B whenever
                    # the caller is unattributed.
                    entry = relay.lookup_entry(
                        arguments.get("relay_id") or "")
                    row_vm = (str(entry.get("vm_id") or "")
                              if entry is not None else "")
                vm_hint = row_vm or ""
            leases.authorize(cfg, lease_id, token, agent, scope,
                             vm_hint=vm_hint, vm_name_hint=vm_name_hint)
            # Issue #23 (review critical 2): present the lease to THIS call's
            # body, so the per-call row the body's vm_lock writes ADOPTS the
            # id instead of conflicting with the agent's own lease. Without
            # this, an unattributed (stdio) caller holding a lease is refused
            # by its OWN lease the moment it presents it. The ContextVar is
            # copied into the worker thread that runs the body; the guard
            # resets it in its finally.
            reset_token = leases.set_presented_lease(lease_id)
            return None, reset_token
        if getattr(cfg.leases, "required", False):
            env = {
                "ok": False,
                "error": (
                    f"{name} needs a lease on this shared controller: acquire one with "
                    f"hyperv_lease_acquire and pass its lease_id and fencing_token"
                ),
                "error_class": "lease_required",
            }
            return errors.enrich_failure(env), None
        # Unleased path. For id-addressed tools the store row supplies the VM
        # (round-3 MAJOR-6); resolution is deferred until candidates exist, so
        # a quiet system pays one indexed query and no spawn. The relay_id
        # family (relay stop, issue #127's two mutating CDP tools) reads the VM
        # back through the relay registry: the relay_id is the caller's handle,
        # and the lease gate still has to know which VM it addresses.
        if not vm_hint and not vm_name_hint and name in (
            "hyperv_guest_job_stop", "hyperv_relay_stop",
            "hyperv_cdp_eval", "hyperv_cdp_input",
        ):
            if name == "hyperv_guest_job_stop":
                row_vm = guestjobs.peek_vm_id(arguments.get("job_id") or "", cfg,
                                              owner=agent)
            else:
                # The relay's VM, read with the rule that matches each tool's
                # body: the two CDP tools read the live registry only, so an
                # owner-filtered read would return "" for a relay owned by
                # another principal and an empty hint would read as "any VM";
                # relay_stop's body also reads the durable store, so it takes
                # the store-aware read instead.
                if name == "hyperv_relay_stop":
                    row_vm = relay.peek_vm_id(
                        arguments.get("relay_id") or "", cfg, owner=agent)
                else:
                    entry = relay.lookup_entry(
                        arguments.get("relay_id") or "")
                    row_vm = (str(entry.get("vm_id") or "")
                              if entry is not None else "")
            vm_hint = row_vm or ""
        # The conflict comparison is GUID-keyed, so the caller's name is
        # resolved to its GUID BEFORE any conflict test (round-6 note). A
        # lease probed with the raw name would have vm_key="test-vm" while the
        # stored row's vm_key is the resolved GUID, and the comparison would
        # silently miss -- which is exactly the bug the frozen AC10 run found.
        #
        # Deferred until a lease ACTUALLY exists that could conflict: this is
        # the branch that would resolve (spawn PowerShell), and paying that on
        # every mutating call would be a real regression. assert_unleased's
        # by-name query answers the common "nobody holds anything" case with
        # an indexed lookup and no spawn; only candidate rows force the GUID.
        if vm_name and not vm_hint:
            # One indexed by-name query answers the common "nobody holds
            # anything" case with no spawn. When it DOES find candidates, the
            # conflict decision still has to be made against the GUID-keyed
            # rows, so resolve the GUID (one spawn, paid only here) and
            # re-check. Resolution failing means the VM does not exist (yet):
            # the name-namespace rows ARE the authoritative identity for that
            # case (review PRR-008 -- deferring here used to leave vm_create's
            # lease with no gate at all), so probe by name and refuse on a
            # hit. The body's own vm_lock re-checks with whatever identity it
            # resolves.
            if not leases.candidates_exist_by_name(cfg, vm_name_hint, agent):
                return None, None
            try:
                ref = vmident.resolve(cfg, vm_name=vm_name)
            except Exception:
                leases.assert_unleased(cfg, agent, scope,
                                       vm_name_hint=vm_name_hint)
                return None, None
            vm_hint = ref.id
        if vm_hint or vm_name_hint:
            leases.assert_unleased(cfg, agent, scope, vm_hint=vm_hint,
                                   vm_name_hint=vm_name_hint)
        return None, None
    except leases.LeaseError as exc:
        return errors.envelope(exc), None
    except policy.PolicyDenied as exc:
        return errors.envelope(exc), None


#: The no-explicit-class sentinel for the guard's rejection writer (PR #123
#: review PRR-007, F6): when a rejection carries no admission class of its
#: own, the auditlog kwarg is OMITTED entirely (auditlog's own _UNSET
#: semantics) so admission_class and admission_wait_ms resolve TOGETHER from
#: the admission ContextVar — a tool-error rejection inside an admitted call
#: keeps both fields instead of a null class beside a measured wait.
_ADMISSION_CLASS_UNSET = object()


def _journal_screenshot(cfg, *, vm_name: str, vm_id: str, save_path: str,
                        width: int, height: int) -> dict:
    """Screenshot seam injected into evidencejournal (issue #131): folded
    capture to a save_path, returning its metadata (frame_hash/saved_path).
    Failures propagate to the journal hook, which records null frames."""
    _img, meta = console.screenshot(
        cfg, vm_name=vm_name or "", width=width or 640, height=height or 480,
        save_path=save_path, vm_id=vm_id or "",
    )
    return dict(meta)


def _harden_tools(mcp: MCPServer) -> None:
    """Stamp additionalProperties:false and reject bad calls at Tool.run.

    mcp 2.x builds argument models with pydantic's default
    extra="ignore", so an undeclared key is silently dropped before the
    tool body runs — a misspelled confirm/verify/elevated flag would fail
    open. The guard below sits at the Tool.run chokepoint (both
    MCPServer.call_tool and direct _tool_manager.call_tool traverse it) and
    handles, with one audited envelope each:

    - UNDECLARED argument keys: rejected as "invalid", argument named,
      tool body never runs.
    - Wrong-TYPED declared arguments: 2.x Tool.run wraps the pydantic
      ValidationError into ToolError before any tool body runs; the guard
      classifies it via the cause ("invalid") and delivers the same audited
      envelope instead of a raw protocol error (issue #9 review
      PRR-001/PRR-002).

    Rejections are audited HERE (one record each) because they happen
    before any tool body's audit region; the audit write is best-effort so
    a broken sink cannot turn a rejection into a raw exception. Tool is a
    pydantic BaseModel, so the wrap is installed with object.__setattr__;
    the marker attribute keeps re-registration from stacking guards.

    Note the 2.x signature: Tool.run takes `context` as a required
    positional argument (2.x passes it positionally through
    ToolManager.call_tool), so the guard must accept and forward it.
    """
    tm = getattr(mcp, "_tool_manager", None)
    tools = list(getattr(tm, "_tools", {}).values()) if tm is not None else []
    if not tools:
        # PRR-015: a silent no-op would revert unknown-argument handling to
        # pydantic's extra="ignore" fail-open. Make the SDK coupling loud.
        logemit.log_line(
            "[hyperv-mcp] WARNING: _harden_tools found no registered tools; "
            "unknown-argument rejection and additionalProperties stamping "
            "were NOT installed (mcp SDK shape changed?)"
        )
        return
    for tool in tools:
        params = getattr(tool, "parameters", None)
        if isinstance(params, dict):
            params["additionalProperties"] = False
        if getattr(tool.run, "_unknown_arg_guard", False):
            continue
        original_run = tool.run

        def _audited_rejection(
            name: str,
            arguments: dict,
            env: dict,
            *,
            admission_class: object = _ADMISSION_CLASS_UNSET,
            retry_after_ms: float | None = None,
            journal_token: Any = None,
        ) -> CallToolResult:
            args = arguments or {}
            # str()-coerce before redaction (credentials.redact raises on
            # non-str) and normalize the empty string to None, so absent ids
            # serialize as JSON null like every other audit row (issue #10).
            def _opt_id(key: str) -> str | None:
                value = str(args.get(key) or "")
                return value or None

            job_id = _opt_id("job_id")
            relay_id = _opt_id("relay_id")
            vm_name = str(args.get("vm_name") or "")
            # A short-lived collector so the rejection row reports an honest
            # breakdown: no tool body ran, so no lock was taken and no process
            # started. The peek calls below can raise, hence the try/finally.
            timing_token = timing.start()
            finished = False
            try:
                if not vm_name:
                    # A rejected by-id follow-up still knows its registry
                    # entry: resolve the VM so the row joins to the start row
                    # like the success path does (impl-review PRR-003).
                    # PRR-007: owner-filtered and guarded, so a foreign id
                    # reads "" and a store failure cannot turn a rejection
                    # into a raw exception.
                    agent_id = auditlog.current_agent_id()
                    try:
                        if job_id:
                            vm_name = guestjobs.peek_vm_name(
                                job_id, _cfg(), owner=agent_id)
                        elif relay_id:
                            vm_name = relay.peek_vm_name(
                                relay_id, _cfg(), owner=agent_id)
                    except Exception:
                        vm_name = ""
                timing_snapshot = timing.finish(timing_token)
                finished = True
            finally:
                # A peek that raised must still reset the ContextVar, or the
                # collector leaks into the event-loop task's context and every
                # later worker-thread hop inherits it.
                if not finished:
                    timing.finish(timing_token)

            # F6 (PR #123 review PRR-007): class and wait resolve as a PAIR.
            # The busy path passes its explicit class + retry hint (no admit
            # was in flight, so the ContextVar handoff would serialize
            # nulls there); every other path OMITS the kwarg entirely so
            # auditlog fills class AND wait together from the admission
            # ContextVar — inside an admitted call (a tool-error rejection)
            # both stay populated, and pre-body (no admit in flight) both
            # serialize null, never a null class beside a measured wait.
            admission_kwargs: dict[str, Any] = {}
            if admission_class is not _ADMISSION_CLASS_UNSET:
                admission_kwargs["admission_class"] = admission_class or None
            try:
                auditlog.log_operation(
                    tool=name,
                    vm_name=vm_name,
                    category="",
                    ok=False,
                    error_class=str(env.get("error_class") or ""),
                    job_id=job_id,
                    relay_id=relay_id,
                    timing=timing_snapshot,
                    retry_after_ms=retry_after_ms,
                    **admission_kwargs,
                )
            except Exception as audit_exc:  # noqa: BLE001 - best-effort: a
                # broken audit sink must not turn a rejection into a raw
                # exception with no envelope (issue #9 review PRR-014).
                logemit.log_line(
                    f"[hyperv-mcp] WARNING: audit write failed for a "
                    f"rejected call on {name}: {audit_exc}"
                )
            if journal_token is not None:
                # issue #131: a refused mutating call still gets its journal
                # line (no frames — nothing dispatched); exactly-once via the
                # token's finished flag.
                evidencejournal.finish_if_unowned(journal_token, env,
                                              outcome="refusal")
            return errors.failure_result(env)

        async def guard(arguments, context=None, convert_result=False, _tool=tool, _run=original_run, **kwargs):
            declared = set((getattr(_tool, "parameters", None) or {}).get("properties", {}))
            unknown = sorted(k for k in (arguments or {}) if k not in declared)
            name = str(getattr(_tool, "name", "unknown-tool"))
            # issue #131: bind the journal token at the single every-call
            # dispatch point (before admission), so EVERY terminal outcome of
            # a mutating call — body, refusal, replay, cancel — resolves
            # exactly one journal line. No-op (None) when no run is open.
            try:
                jtok = (evidencejournal.begin(name, arguments or {})
                        if evidencejournal.has_any_open_run() else None)
            except evidencejournal.JournalReservationRefused as exc:
                return errors.failure_result({
                    "ok": False,
                    "error": f"evidence admission refused: {exc}",
                    "error_class": "evidence_admission_refused",
                    "retryable": True,
                    "retry_after_ms": 1000,
                })
            if jtok is not None and jtok.refusal:
                # Issue #159: no durable admission record could be reserved.
                # Refuse BEFORE admission, operation rows, send-intent or the
                # body. No journal line is written: there is no event identity
                # to cite, and an uncitable line would wedge the seal.
                return errors.failure_result({
                    "ok": False,
                    "error": f"evidence admission refused: {jtok.refusal}",
                    "error_class": "evidence_admission_refused",
                    "retryable": True,
                    "retry_after_ms": 1000,
                })
            if unknown:
                shown = ", ".join(unknown[:8]) + (", ..." if len(unknown) > 8 else "")
                message = (
                    f"unknown argument(s) {shown} for {name}; "
                    f"declared arguments: {sorted(declared)}"
                )[:500]
                retryable, retry_after_ms = errors.retry_fields("invalid")
                return _audited_rejection(name, arguments, {
                    "ok": False,
                    "error": message,
                    "error_class": "invalid",
                    "retryable": retryable,
                    "retry_after_ms": retry_after_ms,
                }, journal_token=jtok)
            # Issue #23: the lease gate. It returns an ENVELOPE (never raises)
            # and is audited exactly like the unknown-argument rejection,
            # because it fires before any tool body's audit region. MINOR-13:
            # a raised LeaseError would escape the enveloping try below and
            # fail the deny-all census's raised == [] assertion.
            lease_env, lease_reset = _lease_gate(name, arguments or {})
            if lease_env is not None:
                return _audited_rejection(name, arguments, lease_env,
                                          journal_token=jtok)
            # Issue #24: durable-operation interception - idempotency replay
            # or conflict refusal, or the detach divert. Gates have already
            # run, so a denied call never reaches here and never mints an op
            # row. The runner's context copy happens inside the consult,
            # BEFORE this finally resets the presented lease, and every exit
            # below flows through the same reset (plan-critic F4).
            try:
                tool_fn = _tool.fn
                try:
                    ops_response, ops_ctx = operations.guard_consult(
                        _cfg(), name, dict(arguments or {}),
                        tool_fn, _runner_slots,
                        preflight=lambda: _operations_preflight(
                            name, dict(arguments or {}), _tool),
                    journal_token=jtok,
                    )
                except UrlElicitationRequiredError:
                    raise
                except Exception as preflight_exc:
                    # Issue #24 (review F2): a preflight refusal
                    # (confirm/category policy, VM policy, SDK argument
                    # validation) is an ORDINARY audited rejection - the same
                    # envelope shape the sync route and the tasks route answer
                    # - never a raw escape, and it must leave the same audit
                    # record every other guard refusal writes. (MINOR-13:
                    # gates answer, they do not raise.)
                    env = errors.envelope(
                        preflight_exc.__cause__ or preflight_exc)
                    return _audited_rejection(name, arguments, env,
                                              journal_token=jtok)
                if ops_response is not None:
                    if ops_response.get("ok") is False:
                        return _audited_rejection(name, arguments, ops_response,
                                                  journal_token=jtok)
                    if ops_response.get("replayed"):
                        # replay/reattach: this call's outcome is the
                        # replayed payload — journal it now (PC4-1).
                        evidencejournal.finish(jtok, ops_response,
                                               outcome="replay")
                    else:
                        # fresh detach: hand the token to the runner so the
                        # divert handle is never journalled as the result.
                        evidencejournal.hand_off(jtok)
                    return errors.success_result([
                        TextContent(text=json.dumps(
                            ops_response, separators=(",", ":"), default=str,
                        ))
                    ])
                # Issue #68 supplement (workstream C): classed admission
                # BEFORE the body dispatch. Every diverting leg (detach
                # handle, replay, conflict) returned above; only a
                # body-bound call admits here, and the detached/task runner
                # admits its own via admit_sync before tool_fn — so each
                # call is admitted exactly once, on the surface that runs
                # the body. The await parks on the EVENT LOOP: the caller
                # holds no worker-thread token while queued, the fair
                # queue/reserve semantics apply ahead of the anyio default
                # limiter (which stays THE thread bound), and the console
                # raw-input surface additionally queues actor-first
                # (capacity 1 per canonical identity, so K agents fanning
                # in on one VM hold no token while queued).
                admission_agent = auditlog.current_agent_id() or "unattributed"
                admission_actor = admission.actor_key_for(name, arguments or {})
                try:
                    ticket = await admission.admit(
                        name,
                        admission_agent,
                        _cfg().admission.wait_s,
                        actor_key=admission_actor,
                    )
                except admission.AdmissionBusy as busy:
                    # The bounded park refused: an ordinary busy rejection
                    # (retryable, the exception's own retry hint) — a keyed
                    # sync row that already exists closes here, never left
                    # working. AFTER the terminal write the row's idem_key
                    # is freed (PR #123 review PRR-001, F1): the busy
                    # refusal is retryable, so a same-key retry mints a
                    # FRESH row and executes instead of replaying this
                    # refusal for the idempotency TTL.
                    if ops_ctx is not None:
                        operations.fail_inline(ops_ctx, busy)
                        operations.release_busy_idem(ops_ctx)
                    busy_env = errors.envelope(busy)
                    return _audited_rejection(
                        name, arguments, busy_env,
                        admission_class=str(admission.classify_tool(name)),
                        retry_after_ms=busy.retry_after_ms,
                        journal_token=jtok,
                    )
                except BaseException as exc:
                    # rb-1 parity for the PARK window (review round 1,
                    # MAJOR 2): a cancellation that lands while the bounded
                    # admit parks must give a keyed sync row the SAME
                    # recovery the rb-1 arm gives the body — fail_inline
                    # closes the WORKING row before the cancellation
                    # propagates. Without this arm a cancelled park leaves
                    # the op row WORKING forever (runner="" so staleness
                    # never retires it) and every same-key retry re-attaches
                    # to the ghost.
                    if ops_ctx is not None:
                        operations.fail_inline(ops_ctx, exc)
                    raise
                # Issue #157 keyed-inline wiring (final critic F1, rounds 2-3):
                # the inline route performs the SAME durable pre-send sequence
                # the runner route performs. The WHOLE block lives inside the
                # body try below so its finally owns the admission release AND
                # the idempotent context unbind on EVERY path (round-3 blocker:
                # early returns before the try leaked the bound context). ORDER:
                # bind the op context first (the route-level commit then takes
                # the generation-validated keyed path), the gate (NON-blocking:
                # the async route answers a retryable busy envelope and frees
                # the idem key per PRR-001), then the attempt-level possibly_sent
                # mark (no vm_key here - the dirty-epoch work stays at the
                # in-body effect boundaries, GUID-keyed by lifecycle), then the
                # generation-fenced heartbeat timer for the body lifetime.
                inline_beat_stop = None
                op_ctx_tokens = None
                try:
                    if ops_ctx is not None:
                        op_ctx_tokens = (
                            operations._current_op_id.set(ops_ctx["op_id"]),
                            operations._current_ops_cfg.set(ops_ctx["cfg"]),
                            operations._current_op_generation.set(
                                int(ops_ctx.get("generation") or 0)),
                        )
                        if not operations._send_gate_acquire(arguments):
                            operations.busy_inline(ops_ctx, name)
                            operations.release_busy_idem(ops_ctx)
                            return _audited_rejection(
                                name, arguments, operations._busy_envelope(name),
                                journal_token=jtok,
                            )
                        # R7-1 (delta impl-review round 7): the gate window is
                        # owned by try/finally, not the except arm — a
                        # BaseException inside the commit bypassed both
                        # release sites and wedged the VM's gate for the
                        # process lifetime. The runner route already owns its
                        # window with a finally.
                        try:
                            try:
                                operations.commit_send_intent(_cfg())
                            except Exception as mark_exc:
                                operations.fail_inline(ops_ctx, mark_exc)
                                return _audited_rejection(
                                    name, arguments, errors.envelope(mark_exc),
                                    journal_token=jtok,
                                )
                            except BaseException as boom:
                                # R8-1 (delta review round 8): a BaseException
                                # escaping the commit window reconciles the
                                # attempt by its durable send provenance
                                # before propagating - an unmarked row is the
                                # definitive pre-send refusal (terminal
                                # interrupted), a marked row keeps the
                                # protected unknown identity.
                                operations.reconcile_interrupted_commit(
                                    ops_ctx, boom)
                                raise
                            inline_beat_stop = operations.start_inline_heartbeat(ops_ctx)
                        finally:
                            operations._send_gate_release(arguments)
                    try:
                        evidencejournal.arm(jtok)
                        result = await _run(arguments, context, convert_result=convert_result, **kwargs)
                        if ops_ctx is not None:
                            operations.complete_inline(ops_ctx, result)
                        evidencejournal.finish(jtok, result, outcome="body")
                        return result
                    except UrlElicitationRequiredError as exc:
                        if ops_ctx is not None:
                            operations.fail_inline(ops_ctx, exc)
                        raise
                    except Exception as exc:
                        # 2.x Tool.run wraps both failure shapes into a ToolError /
                        # UnexpectedToolError whose OWN text drops the original: the
                        # pydantic ValidationError for a declared-but-mistyped
                        # argument, and any tool-body crash. Classify the CAUSE so
                        # validation failures say "invalid" and crashes carry the
                        # real message (1.x ToolError parity).
                        cause = exc.__cause__
                        if cause is not None and not isinstance(cause, ValueError):
                            # A crash also never reaches the SDK's own crash logger
                            # once this guard returns an envelope, so log it here.
                            # Issue #57: the root logger's stderr handler prints
                            # the message AND the traceback unprefixed, so the
                            # line reached the controller log without a
                            # timestamp. The shared emitter keeps the traceback
                            # and prefixes EVERY line of it.
                            logemit.log_exception(
                                f"tool {name} raised an unexpected exception"
                            )
                        env = errors.envelope(cause if cause is not None else exc)
                        if ops_ctx is not None:
                            operations.fail_inline(ops_ctx, cause if cause is not None else exc)
                        return _audited_rejection(name, arguments, env,
                                                  journal_token=jtok)
                    except BaseException as exc:
                        # Review rb-1: CancelledError (client disconnect / server
                        # shutdown) is a BaseException - without this arm a sync
                        # keyed row stays working forever after a disconnect.
                        # fail_inline records the outcome; the cancellation still
                        # propagates. This arm MUST come after `except Exception`
                        # so ordinary tool errors still get the envelope path.
                        if ops_ctx is not None:
                            operations.fail_inline(ops_ctx, exc)
                        raise
                finally:
                    # Issue #157 keyed-inline: the body-lifetime beat timer
                    # stops on EVERY exit (a LIVE body kept its heartbeat
                    # fresh; a crashed body lapses to unknown per contract).
                    if inline_beat_stop is not None:
                        inline_beat_stop()
                    if op_ctx_tokens is not None:
                        # The tuple is heterogeneous (Token[str]/[object]/[int]);
                        # reset positionally so mypy sees each exact type, and
                        # swallow stale-token ValueErrors from earlier arms.
                        for var, tok in (
                                (operations._current_op_id, op_ctx_tokens[0]),
                                (operations._current_ops_cfg, op_ctx_tokens[1]),
                                (operations._current_op_generation, op_ctx_tokens[2])):
                            try:
                                var.reset(tok)  # type: ignore[arg-type]
                            except ValueError:
                                pass  # already reset by an earlier exit arm
                        op_ctx_tokens = None
                    # issue #131 (PC4-1): a terminal outcome that skipped
                    # an explicit finish (park cancellation, body
                    # BaseException re-raise) still journals exactly one
                    # cancel line; resolved/handed-off tokens no-op.
                    evidencejournal.finish_if_unowned(jtok, None, outcome="cancel")
                    # Issue #68 supplement: every exit (success, failure,
                    # rejection, cancellation) releases both admission
                    # stages and resets the audit ContextVar, so no permit,
                    # actor slot, or class/wait telemetry ever bleeds into
                    # the next call on this request context.
                    await admission.release(ticket)
            finally:
                # issue #131: last-ditch resolve for escapes before the
                # inner try (elicit raise from guard_consult); idempotent.
                evidencejournal.finish_if_unowned(jtok, None, outcome="cancel")
                # Issue #23: the presented lease rides only THIS call. The
                # reset must cover every exit (success, failure, rejection,
                # replay, detach) or a stale lease id leaks into the next call
                # on the same request context.
                if lease_reset is not None:
                    leases.reset_presented_lease(lease_reset)

        guard._unknown_arg_guard = True  # type: ignore[attr-defined]
        object.__setattr__(tool, "run", guard)


# ---------------------------------------------------------------------------
# entry points
# ---------------------------------------------------------------------------

def hyperv_evidence_run_verify(run_dir: str = "", *,
                               admin: bool = False) -> dict:
    """Verify a sealed evidence run directory (issue #159, read-only).

    Re-derives every path digest and event fact from the run directory and the
    durable admission records, then compares them with the committed verifier
    reference. It never trusts the run directory's own manifest digest, and it
    never writes to the run directory.

    The caller identity is the authenticated agent context, never a
    caller-supplied argument. ``admin`` is the local-CLI authority (the process
    can already read the files); an unrestricted configuration is the server's
    administrative bypass.

    Args:
        run_dir: Host directory of a previously sealed evidence run
        admin: Local filesystem authority, used by the CLI entry point only
    Returns: {ok, verified, run_id, manifest_digest, policy_version,
        seal_generation, reasons}
    """
    return evidencejournal.verify_run(run_dir, admin=admin)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hyperv-mcp", description="Hyper-V MCP server (stdio transport)"
    )
    parser.add_argument(
        # --v/--ver stay exact aliases: the new --verify-evidence would
        # otherwise make the old abbreviations ambiguous (review F-012).
        "--version", "--ver", "--v", action="version",
        version=f"%(prog)s {VERSION}",
    )
    parser.add_argument(
        "--check-env", action="store_true",
        help="print the effective policy and credential configuration, plus "
             "runtime provenance (PowerShell probe, config digest, git "
             "revision), then exit",
    )
    parser.add_argument(
        "--verify-evidence", metavar="RUN_DIR", default=None,
        help="verify a sealed evidence run directory and exit (0 verified, "
             "1 not verified)",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--proxy", metavar="URL", default=None,
        help="run as a thin stdio->streamable-HTTP proxy to the shared "
             "controller at URL (e.g. http://127.0.0.1:8787/mcp) instead of "
             "serving in-process; never starts a controller",
    )
    mode.add_argument(
        "--standalone", action="store_true",
        help="serve this client with a private in-process server (the "
             "pre-0.4.0 behavior) instead of proxying to the shared "
             "controller; coordination state stays per-process",
    )
    ns = parser.parse_args(argv)

    if ns.verify_evidence is not None and (
            ns.check_env or ns.standalone or ns.proxy):
        # An explicit mode must never be silently dropped by another one
        # (review F-012 / subprocess-platform-verify-argparse).
        parser.error(
            "--verify-evidence cannot be combined with --check-env, "
            "--standalone or --proxy")

    if ns.check_env:
        try:
            cfg = bootstrap()
        except ConfigError as exc:
            print(f"CONFIG ERROR: {exc}", file=sys.stderr)
            return 2
        print(f"hyperv-mcp {VERSION}")
        print(cfg.policy_summary())
        host_target = cfg.hyperv.host
        print(f"hyperv.target {'remote host ' + host_target if host_target else 'local host'}")
        # Issue #30: each configured profile's name, VM patterns and secret
        # SOURCE name (+ set/not-set) — never the secret value itself.
        for profile in cfg.credential_profiles:
            src_name = profile.password_env or profile.password_file
            is_file = bool(profile.password_file)
            status = (
                ("present" if os.path.isfile(src_name) else "missing")
                if is_file
                else ("set" if src_name in os.environ else "not set")
            )
            print(f"profile {profile.name:28}{','.join(profile.vm_patterns)}")
            print(
                f"  admin={profile.username} secret_source={src_name} [{status}]"
            )
            if profile.victim_username:
                vsrc = profile.victim_password_env or profile.victim_password_file
                vstatus = (
                    ("present" if os.path.isfile(vsrc) else "missing")
                    if profile.victim_password_file
                    else ("set" if vsrc in os.environ else "not set")
                )
                print(
                    f"  victim={profile.victim_username} "
                    f"secret_source={vsrc} [{vstatus}]"
                )
        for name in (
            "HYPERV_GUEST_USERNAME", "HYPERV_GUEST_PASSWORD", "HYPERV_GUEST_PASSWORD_FILE",
            "HYPERV_GUEST_VICTIM_USERNAME", "HYPERV_GUEST_VICTIM_PASSWORD",
            "HYPERV_GUEST_VICTIM_PASSWORD_FILE", "HYPERV_HOST_USERNAME",
            "HYPERV_HOST_PASSWORD", "HYPERV_HOST_PASSWORD_FILE",
            "HYPERV_MCP_CONFIG",
            "HYPERV_MCP_UNRESTRICTED", "HYPERV_MCP_HTTP_TOKEN",
            "HYPERV_MCP_STATE_DB",
        ):
            print(f"{name:36}{'set' if name in os.environ else 'not set'}")
        # http.agents decides proxy/controller auth in agents-mode; name the
        # variables this run actually depends on (they are env VAR NAMES only).
        listed = (
            "HYPERV_GUEST_USERNAME HYPERV_GUEST_PASSWORD HYPERV_GUEST_PASSWORD_FILE "
            "HYPERV_GUEST_VICTIM_USERNAME HYPERV_GUEST_VICTIM_PASSWORD "
            "HYPERV_GUEST_VICTIM_PASSWORD_FILE HYPERV_HOST_USERNAME "
            "HYPERV_HOST_PASSWORD HYPERV_HOST_PASSWORD_FILE HYPERV_MCP_CONFIG "
            "HYPERV_MCP_UNRESTRICTED HYPERV_MCP_HTTP_TOKEN HYPERV_MCP_STATE_DB"
        ).split()
        for agent_var in sorted(set(cfg.http.agents.values())):
            if agent_var not in listed:
                print(f"{agent_var:36}{'set' if agent_var in os.environ else 'not set'}")
        if host_target:
            # The composed hop IS the probe: it validates exactly the
            # agent→host leg (and identity) the tools use — no inner
            # self-hop (cubic PR #47 round: a probe-body Invoke-Command
            # double-hopped host→host→self and could misreport UNREACHABLE
            # while tools succeeded). Transport-missing is fail-soft like
            # _powershell_provenance.
            probe_script, probe_stdin = pswindows.compose_remote(cfg, "'OK'")
            try:
                result = pswindows.run_ps(
                    probe_script, timeout_s=8, stdin_b64=probe_stdin
                )
            except pswindows.PowerShellTransportError as exc:
                result = pswindows.PSResult(returncode=1, stderr=f"unavailable: {exc}")
            except pswindows.PowerShellBusy as exc:
                result = pswindows.PSResult(returncode=1, stderr=f"pool busy: {exc}")
            if result.ok() and result.stdout.strip() == "OK":
                detail = "OK"
            elif "pool busy" in result.stderr:
                # Pool saturation is a capacity condition, not connectivity:
                # label it distinctly so operators are not sent to WinRM
                # remedies (README troubleshooting has the matching row).
                detail = "POOL_BUSY: " + result.stderr.strip()
            else:
                detail = "UNREACHABLE: " + (
                    result.stderr.strip()
                    or result.stdout.strip()
                    or "unknown error"
                )
            print(f"hyperv.target_probe {pswindows.redact(detail)}")
        ps_info = _powershell_provenance(cfg)
        print(f"powershell.path {ps_info['path']}")
        print(f"powershell.edition {ps_info['edition']}")
        print(f"powershell.version {ps_info['version']}")
        print(f"powershell.psmodulepath {ps_info['psmodulepath']}")
        print(f"config.path {cfg.config_path or '(none)'}")
        print(f"config.sha256 {cfg.config_sha256}")
        print(f"git.revision {_git_revision()}")
        return 0

    if ns.verify_evidence is not None:
        # Issue #159: a fresh process can verify a sealed run without booting
        # the Hyper-V machinery. The verifier store is resolved from the
        # durable state-database path, and only JSON reaches stdout.
        try:
            cfg = Config.load()
        except ConfigError as exc:
            print(f"CONFIG ERROR: {exc}", file=sys.stderr)
            return 2
        evidencejournal.install(
            get_config=lambda: cfg,
            is_mutating=lambda name: False,
            screenshot=lambda *a, **k: {},
        )
        try:
            # The CLI is the local filesystem principal that can already read
            # the bundle, so it carries local admin authority; the in-process
            # MCP reader stays owner-scoped (final-critic FC-2).
            verdict = hyperv_evidence_run_verify(
                ns.verify_evidence, admin=True)
        except Exception as exc:  # noqa: BLE001 - the CLI always answers JSON
            verdict = {"ok": False, "verified": False, "run_id": "",
                       "manifest_digest": "",
                       "reasons": [f"verification raised: {exc}"]}
        finally:
            evidencejournal.shutdown()
        print(json.dumps(verdict, indent=2, sort_keys=True))
        return 0 if verdict.get("ok") else 1

    if ns.standalone:
        try:
            bootstrap()
        except ConfigError as exc:
            print(f"CONFIG ERROR: {exc}", file=sys.stderr)
            return 2

        mcp_run = get_mcp()
        mcp_run.run()
        return 0

    # Default and --proxy mode: a thin bridge to the ONE shared controller,
    # so per-VM locks, job/relay registries and the audit sink cover every
    # agent. The proxy never bootstraps Hyper-V machinery and never falls
    # back to in-process serving; an unreachable or rejecting controller is
    # a JSON-RPC error to the client, not a private server.
    try:
        cfg = Config.load()
    except ConfigError as exc:
        print(f"CONFIG ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        token, token_env_name = stdio_proxy.resolve_proxy_token(cfg)
        if ns.proxy:
            url = stdio_proxy.validate_proxy_url(ns.proxy)
        else:
            url = stdio_proxy.validate_proxy_url(
                stdio_proxy.default_controller_url(cfg.http.host, cfg.http.port)
            )
            if not stdio_proxy.port_listening(cfg.http.host, cfg.http.port):
                stdio_proxy.ensure_controller(cfg)
        return stdio_proxy.run_proxy(url, token, token_env_name)
    except stdio_proxy.ProxyRefused as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


def _operations_task_preflight(name: str, arguments: dict) -> None:
    """The tasks-interceptor preflight: resolves the registered Tool so the
    SDK argument validation runs (R13), then the shared synchronous gates."""
    tools = getattr(get_mcp(), "_tool_manager", None)
    tool = (getattr(tools, "_tools", {}) or {}).get(name)
    _operations_preflight(name, arguments, tool)


if __name__ == "__main__":
    # Deliberately the LAST executable statement: running via
    # `python -m hyperv_mcp.server` (the --check-env diagnostic path and the
    # issue-#30 acceptance argv) executes top-to-bottom, so everything main()
    # can reach — including the bootstrap()'s tasks-extension preflight above
    # — must already be defined. A def placed after this block used to
    # NameError on exactly the configs that loaded far enough to register
    # tools (masked at base only because the bad-config run died earlier).
    sys.exit(main())
