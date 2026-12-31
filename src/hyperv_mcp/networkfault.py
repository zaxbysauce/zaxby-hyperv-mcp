"""Bounded network-fault profiles, backends, and recovery lifecycle.

This capability is deliberately manifest-driven: callers choose a registered
backend and a bounded profile, while host, router, proxy, and guest identities
come only from operator configuration.
"""
from __future__ import annotations

import json
import logging
import math
import os
import sqlite3
import time
import urllib.error
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from . import agent_isolation, credentials, leases, policy, pswindows, statestore
from .config import Config

SCOPE = "network_fault"
CATEGORY = "network_fault"
STATE_APPLIED = "applied"
STATE_UNKNOWN = "unknown"
STATE_CLEARED = "cleared"
STATE_PARTIAL = "partial"

_LOGGER = logging.getLogger(__name__)


class NetworkFaultError(RuntimeError):
    """Base refusal with a stable machine-readable reason."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


class NetworkFaultInvalid(NetworkFaultError):
    pass


class NetworkFaultDenied(NetworkFaultError):
    pass


class NetworkFaultConflict(NetworkFaultError):
    pass


class NetworkFaultUnknown(NetworkFaultError):
    pass


@dataclass(frozen=True)
class FaultRequest:
    backend_id: str
    vm_key: str
    owner: str
    desired: dict[str, Any] = field(default_factory=dict)
    confirm: bool = False
    acknowledge: bool = False
    ttl_s: int | None = None


@dataclass(frozen=True)
class ValidatedProfile:
    desired: dict[str, Any]
    path_key: str
    shared: bool = False


@dataclass(frozen=True)
class NetworkFaultProfile:
    profile_id: str
    backend_id: str
    vm_key: str
    path_key: str
    owner: str
    generation: int
    ttl_s: int
    expires_at: float
    baseline: dict[str, Any]
    desired: dict[str, Any]
    effective: dict[str, Any]
    state: str
    acknowledged: bool = False


@dataclass(frozen=True)
class RouterTopology:
    topology_id: str
    management_nic: str
    data_interface: str
    egress_queues: Mapping[str, str]
    ipv4_covered: bool = True
    ipv6_covered: bool = True
    supported_impairments: tuple[str, ...] = ("delay", "loss", "rate", "reorder")
    shared_path: bool = False


@dataclass(frozen=True)
class ToxiproxyService:
    service_id: str
    proxy_id: str
    listener: str
    upstream: str
    protocol: str = "tcp"
    tls_passthrough: bool = False
    supported_toxics: tuple[str, ...] = ("latency", "timeout", "bandwidth")
    shared_listener: bool = False


@dataclass(frozen=True)
class WinDivertTemplate:
    template_id: str
    guest_id: str
    fixture_id: str = ""
    bounded: bool = True
    approved: bool = True
    shared_guest: bool = False


def _error_text(exc: BaseException) -> str:
    return f"network fault backend could not be reached: {type(exc).__name__}"


def _canonical_vm_key(vm_key: str) -> str:
    """Delegate to the store-layer canonicalizer (issue #180 reviews R2/R5):
    ONE function normalizes caller hints, stored vm_key values, and configured
    shared-VM lists, so the service and the store's conflict comparison can
    never disagree on the normal form."""
    return statestore.canonical_vm_key(vm_key)


def _dict(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise NetworkFaultInvalid("profile must be an object", reason="invalid_bounds")
    return dict(value)


def _number(value: Any, low: float, high: float, label: str) -> float | int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise NetworkFaultInvalid(f"{label} must be numeric", reason="invalid_bounds")
    if not math.isfinite(float(value)) or not low <= float(value) <= high:
        raise NetworkFaultInvalid(f"{label} is outside its finite range", reason="invalid_bounds")
    return value


class NativeBandwidthBackend:
    backend_id = "native_hyperv_bandwidth"
    path_kind = "vm"
    MIN_BITS_PER_S = 1_000
    MAX_BITS_PER_S = 100_000_000_000

    def __init__(self, *, host: Any, shared_vms: Iterable[str] = ()) -> None:
        self.host = host
        # Review R2 (issue #180): configured identities canonicalize to the
        # SAME normal form as canonicalized requests — a mixed-case native_vms
        # entry must not silently lose shared-native exclusivity after the
        # request hint is canonicalized.
        self.shared_vms = {_canonical_vm_key(str(item)) for item in shared_vms}
        self._selected: dict[str, str] = {}

    def validate(self, desired: dict, *, request: FaultRequest) -> ValidatedProfile:
        if set(desired) - {"adapter_id", "bits_per_s"}:
            raise NetworkFaultDenied("native request contains unknown keys", reason="not_allowlisted")
        cap = desired.get("bits_per_s")
        if isinstance(cap, bool) or not isinstance(cap, int) or not self.MIN_BITS_PER_S <= cap <= self.MAX_BITS_PER_S:
            raise NetworkFaultInvalid("bandwidth cap is outside the documented range", reason="invalid_bounds")
        adapter_id = desired.get("adapter_id")
        if adapter_id is not None and (not isinstance(adapter_id, str) or not adapter_id):
            raise NetworkFaultInvalid("adapter_id must be a non-empty string", reason="invalid_bounds")
        adapters = self.host.adapters(request.vm_key)
        if not adapters:
            raise NetworkFaultInvalid("target is not a guest VM", reason="invalid_target")
        if adapter_id is None:
            guests = [a for a in adapters if not a.get("is_management_os", False)]
            if len(guests) != 1:
                raise NetworkFaultInvalid("adapter selection is ambiguous", reason="ambiguous_target")
            adapter_id = guests[0].get("adapter_id")
        matches = [a for a in adapters if a.get("adapter_id") == adapter_id]
        if len(matches) != 1 or matches[0].get("is_management_os", False):
            raise NetworkFaultInvalid("adapter is not a guest adapter", reason="invalid_target")
        self._selected[request.vm_key] = str(adapter_id)
        shared = request.vm_key in self.shared_vms
        path = f"native_hyperv_bandwidth:vm:{request.vm_key}:{adapter_id}"
        return ValidatedProfile({"adapter_id": adapter_id, "bits_per_s": cap}, path, shared)

    def baseline(self, desired: dict, *, request: FaultRequest, path_key: str) -> dict:
        try:
            baseline = dict(self.host.read_bandwidth(request.vm_key, desired["adapter_id"]))
        except NetworkFaultError:
            raise
        except Exception as exc:
            raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc
        baseline["adapter_id"] = desired["adapter_id"]
        return baseline

    def apply(self, desired: dict, *, request: FaultRequest, path_key: str, generation: int) -> dict:
        try:
            self.host.write_bandwidth(request.vm_key, desired["adapter_id"], desired["bits_per_s"])
            return self.readback(desired, request=request, path_key=path_key, generation=generation)
        except NetworkFaultError:
            raise
        except Exception as exc:
            raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc

    def readback(
        self, desired: dict, *, request: FaultRequest, path_key: str, generation: int,
        baseline: dict[str, Any] | None = None,
    ) -> dict:
        try:
            result = self.host.read_bandwidth(request.vm_key, desired["adapter_id"])
            cap = result.get("bits_per_s")
            baseline_cap = (baseline or {}).get("bits_per_s")
            cleared = cap == baseline_cap or (baseline_cap is None and cap == 0)
            state = STATE_CLEARED if baseline is not None and cleared else (
                STATE_APPLIED if cap == desired.get("bits_per_s") else (
                    STATE_CLEARED if cleared else STATE_UNKNOWN
                )
            )
            return {"state": state, "adapter_id": desired["adapter_id"], "bits_per_s": cap}
        except Exception as exc:
            raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc

    def clear(self, desired: dict, *, request: FaultRequest, path_key: str, generation: int) -> dict:
        context = desired
        baseline = context.get("baseline", {})
        bits = baseline.get("bits_per_s")
        adapter_id = context.get("effective", {}).get("adapter_id") or context.get("baseline", {}).get("adapter_id") or request.desired.get("adapter_id", "")
        baseline_adapter_id = context.get("baseline", {}).get("adapter_id")
        if baseline_adapter_id and adapter_id != baseline_adapter_id:
            raise NetworkFaultUnknown(
                "native baseline belongs to a different adapter", reason="baseline_mismatch")
        try:
            self.host.write_bandwidth(request.vm_key, adapter_id, bits)
            return {"state": STATE_CLEARED, "adapter_id": adapter_id, "bits_per_s": bits}
        except Exception as exc:
            raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc


class NetemBackend:
    backend_id = "netem"
    path_kind = "vm"
    _ranges = {"delay": (0, 1_000_000), "loss": (0, 100), "rate": (1, 100_000_000_000), "reorder": (0, 100)}
    _directions = {"client_to_service", "service_to_client"}

    def __init__(self, *, router: Any, topologies: Mapping[str, RouterTopology]) -> None:
        self.router = router
        self.topologies = dict(topologies)

    def validate(self, desired: dict, *, request: FaultRequest) -> ValidatedProfile:
        if set(desired) != {"topology_id", "impairments"}:
            raise NetworkFaultDenied("netem request keys are not allowlisted", reason="not_allowlisted")
        topology_id = desired.get("topology_id")
        topology = self.topologies.get(topology_id) if isinstance(topology_id, str) else None
        if topology is None or not topology.management_nic or topology.management_nic == topology.data_interface or not topology.ipv4_covered or not topology.ipv6_covered:
            raise NetworkFaultInvalid("topology is invalid or bypassable", reason="invalid_topology")
        impairments = desired.get("impairments")
        if not isinstance(impairments, dict) or not impairments:
            raise NetworkFaultInvalid("impairments must be a non-empty object", reason="invalid_bounds")
        normalized: dict[str, dict[str, Any]] = {}
        for direction, values in impairments.items():
            if direction not in self._directions or direction not in topology.egress_queues:
                raise NetworkFaultDenied("direction is not supported by topology", reason="unsupported_capability")
            if not isinstance(values, dict) or not values:
                raise NetworkFaultInvalid("direction impairment must be a non-empty object", reason="invalid_bounds")
            normalized[direction] = {}
            for kind, magnitude in values.items():
                if kind not in topology.supported_impairments or kind not in self._ranges:
                    raise NetworkFaultDenied("impairment is not supported", reason="unsupported_capability")
                low, high = self._ranges[kind]
                normalized[direction][kind] = _number(magnitude, low, high, kind)
        path = f"netem:vm:{request.vm_key}:{topology.topology_id.rsplit('/', 1)[-1]}"
        return ValidatedProfile(normalized, path, topology.shared_path)

    def baseline(self, desired: dict, *, request: FaultRequest, path_key: str) -> dict:
        return {"state": STATE_CLEARED}

    def _topology_for(self, desired: dict, path_key: str) -> RouterTopology:
        topology_id = desired.get("topology_id")
        topology = self.topologies.get(topology_id) if isinstance(topology_id, str) else None
        if topology is None:
            topology_key = path_key.rsplit(":", 1)[-1]
            topology = next(
                (item for item in self.topologies.values()
                 if item.topology_id.rsplit("/", 1)[-1] == topology_key),
                None,
            )
        if topology is None:
            raise NetworkFaultInvalid("topology is no longer registered", reason="invalid_topology")
        return topology

    def apply(self, desired: dict, *, request: FaultRequest, path_key: str, generation: int) -> dict:
        topology = self._topology_for(request.desired, path_key)
        path_id = topology.topology_id
        written: dict[str, Any] = {}
        errors = False
        for direction, impairment in desired.items():
            try:
                self.router.write(path_id=path_id, direction=direction, impairment=impairment, generation=generation)
                written[direction] = dict(impairment)
            except NetworkFaultError:
                raise
            except Exception:
                errors = True
        readback = self._read_directions(desired, topology)
        if errors and readback:
            readback["state"] = STATE_PARTIAL
        return readback

    def _read_directions(self, desired: dict, topology: RouterTopology) -> dict[str, Any]:
        result: dict[str, Any] = {}
        active = 0
        for direction in desired:
            try:
                row = self.router.read(path_id=topology.topology_id, direction=direction)
            except Exception as exc:
                raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc
            if row.get("active"):
                result[direction] = dict(row.get("impairment", {}))
                active += 1
        state = STATE_APPLIED if active == len(desired) else STATE_PARTIAL if active else STATE_CLEARED
        result["state"] = state
        return result

    def readback(
        self, desired: dict, *, request: FaultRequest, path_key: str, generation: int,
        baseline: dict[str, Any] | None = None,
    ) -> dict:
        topology = self._topology_for(request.desired, path_key)
        result = self._read_directions(desired, topology)
        if result.get("state") == STATE_PARTIAL:
            return {**result, "state": STATE_PARTIAL}
        return result

    def clear(self, desired: dict, *, request: FaultRequest, path_key: str, generation: int) -> dict:
        context = desired
        effective = context.get("effective", {})
        topology = self._topology_for(request.desired, path_key)
        for direction, value in effective.items():
            if direction == "state":
                continue
            if value:
                self.router.delete(path_id=topology.topology_id, direction=direction, generation=generation)
        return {"state": STATE_CLEARED}


class ToxiproxyBackend:
    backend_id = "toxiproxy"
    path_kind = "listener"
    MODES = ("tcp", "tls_passthrough")
    _attrs = {"latency": {"latency": (0, 600_000), "jitter": (0, 600_000)},
              "timeout": {"timeout": (0, 600_000)},
              "bandwidth": {"rate": (1, 1_000_000)}}

    def __init__(self, *, proxy: Any, services: Mapping[str, ToxiproxyService]) -> None:
        self.proxy = proxy
        self.services = dict(services)

    def validate(self, desired: dict, *, request: FaultRequest) -> ValidatedProfile:
        if set(desired) - {"service_id", "toxic", "protocol"}:
            raise NetworkFaultDenied("toxiproxy request contains an operator-owned key", reason="not_allowlisted")
        service_id = desired.get("service_id")
        service = self.services.get(service_id) if isinstance(service_id, str) else None
        if service is None:
            raise NetworkFaultDenied("service is not allowlisted", reason="not_allowlisted")
        if desired.get("protocol", service.protocol) != service.protocol or service.protocol != "tcp":
            raise NetworkFaultDenied("only configured TCP services are supported", reason="unsupported_capability")
        toxic = desired.get("toxic")
        if not isinstance(toxic, dict) or set(toxic) != {"type", "attributes"}:
            raise NetworkFaultInvalid("toxic requires type and attributes", reason="invalid_bounds")
        kind, attrs = toxic.get("type"), toxic.get("attributes")
        if kind not in service.supported_toxics or kind not in self._attrs:
            raise NetworkFaultDenied("toxic is not supported", reason="unsupported_capability")
        if not isinstance(attrs, dict) or set(attrs) - set(self._attrs[kind]) or not attrs:
            raise NetworkFaultInvalid("toxic attributes are invalid", reason="invalid_bounds")
        normalized = {k: _number(v, *self._attrs[kind][k], k) for k, v in attrs.items()}
        path_id = service.listener if service.shared_listener else service.proxy_id
        path = f"toxiproxy:listener:{path_id}"
        return ValidatedProfile({"service_id": service_id, "toxic": {"type": kind, "attributes": normalized}}, path, service.shared_listener)

    def baseline(self, desired: dict, *, request: FaultRequest, path_key: str) -> dict:
        return {"toxics": []}

    def _service_for(self, desired: dict, path_key: str) -> ToxiproxyService:
        service_id = desired.get("service_id")
        service = self.services.get(service_id) if isinstance(service_id, str) else None
        if service is None:
            service = next(
                (item for item in self.services.values()
                 if path_key.endswith(item.proxy_id) or path_key.endswith(item.listener)),
                None,
            )
        if service is None:
            raise NetworkFaultInvalid("service is no longer registered", reason="not_allowlisted")
        return service

    def apply(self, desired: dict, *, request: FaultRequest, path_key: str, generation: int) -> dict:
        service = self._service_for(request.desired, path_key)
        toxic = {"type": desired["toxic"]["type"], **desired["toxic"]["attributes"]}
        try:
            self.proxy.apply_toxic(proxy_id=service.proxy_id, toxic=toxic, generation=generation)
            return self.readback(desired, request=request, path_key=path_key, generation=generation)
        except NetworkFaultError:
            raise
        except Exception as exc:
            raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc

    def _effective(self, service: ToxiproxyService, toxics: list[dict], state: str) -> dict:
        return {"state": state, "proxy_id": service.proxy_id, "listener": service.listener,
                "upstream": service.upstream, "protocol": "tcp",
                "mode": "tls_passthrough" if service.tls_passthrough else "tcp", "toxics": toxics}

    def readback(
        self, desired: dict, *, request: FaultRequest, path_key: str, generation: int,
        baseline: dict[str, Any] | None = None,
    ) -> dict:
        service = self._service_for(request.desired, path_key)
        try:
            toxics = list(self.proxy.read_proxy(proxy_id=service.proxy_id).get("toxics", []))
        except Exception as exc:
            raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc
        kind = desired.get("toxic", {}).get("type", "")
        present = [t for t in toxics if str(t.get("type")) == kind]
        state = STATE_APPLIED if present else STATE_CLEARED
        return self._effective(service, present, state)

    def clear(self, desired: dict, *, request: FaultRequest, path_key: str, generation: int) -> dict:
        context = desired
        effective = context.get("effective", {})
        service = self._service_for(request.desired, path_key)
        for toxic in effective.get("toxics", []):
            self.proxy.remove_toxic(proxy_id=service.proxy_id, toxic_name=str(toxic.get("type", "")), generation=generation)
        return self._effective(service, [], STATE_CLEARED)


class WinDivertBackend:
    backend_id = "windivert"
    path_kind = "guest"
    REQUIRED_VERSION = "2.2.0"

    def __init__(self, *, agent: Any, templates: Mapping[str, WinDivertTemplate], required_version: str = "") -> None:
        self.agent = agent
        self.templates = dict(templates)
        self.required_version = required_version or self.REQUIRED_VERSION
        self._attestations: dict[str, dict[str, Any]] = {}

    def _attest(self, template: WinDivertTemplate) -> dict[str, Any]:
        from . import vmlocks

        try:
            if isinstance(self.agent, WinDivertAgentClient):
                attestation = self.agent.attestation(template_id=template.template_id)
            else:
                attestation = self.agent.attestation()
        except (leases.LeaseConflict, vmlocks.VMBusy) as exc:
            raise NetworkFaultConflict(
                "guest fault call is blocked by concurrent lease activity",
                reason="conflict") from exc
        except Exception as exc:
            raise NetworkFaultDenied("managed guest capability is unavailable", reason="unsupported_capability") from exc
        attested_guest = attestation.get("guest_id") if isinstance(attestation, dict) else None
        identity_matches = (
            attested_guest == template.guest_id
            if isinstance(self.agent, WinDivertAgentClient)
            else attested_guest in (None, template.guest_id)
        )
        if (not isinstance(attestation, dict) or attestation.get("verified") is not True
                or attestation.get("admin") is not True or attestation.get("version") != self.required_version
                or not identity_matches):
            raise NetworkFaultDenied("managed guest capability is not verified", reason="unsupported_capability")
        self._attestations[template.guest_id] = dict(attestation)
        return self._attestations[template.guest_id]

    def validate(self, desired: dict, *, request: FaultRequest) -> ValidatedProfile:
        if set(desired) - {"template_id"}:
            raise NetworkFaultDenied("caller-supplied filter is not allowed", reason="not_allowlisted")
        template_id = desired.get("template_id")
        template = self.templates.get(template_id) if isinstance(template_id, str) else None
        if template is None or not template.approved:
            raise NetworkFaultDenied("template is not approved", reason="not_allowlisted")
        if not template.bounded:
            raise NetworkFaultDenied("unbounded filters are unsupported", reason="unsupported_capability")
        if not template.fixture_id:
            raise NetworkFaultDenied("template requires a synthetic fixture", reason="not_allowlisted")
        if not isinstance(template_id, str) or not template_id:
            raise NetworkFaultInvalid("template_id is required", reason="invalid_bounds")
        self._attest(template)
        return ValidatedProfile({"template_id": template_id}, f"windivert:guest:{template.guest_id}", template.shared_guest)

    def baseline(self, desired: dict, *, request: FaultRequest, path_key: str) -> dict:
        return {"pass_through": True}

    def _template_for(self, desired: dict, path_key: str) -> WinDivertTemplate:
        template_id = desired.get("template_id")
        template = self.templates.get(template_id) if isinstance(template_id, str) else None
        if template is None:
            template = next((item for item in self.templates.values() if path_key.endswith(item.guest_id)), None)
        if template is None:
            raise NetworkFaultInvalid("template is no longer registered", reason="not_allowlisted")
        attestation = self._attestations.get(template.guest_id)
        if attestation is None:
            try:
                attestation = self._attest(template)
            except Exception as exc:
                raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc
        if attestation.get("verified") is not True or attestation.get("admin") is not True or attestation.get("version") != self.required_version:
            raise NetworkFaultUnknown("selected guest capability is not verified during recovery", reason="unreachable")
        return template

    def apply(self, desired: dict, *, request: FaultRequest, path_key: str, generation: int) -> dict:
        template = self._template_for(request.desired, path_key)
        try:
            if isinstance(self.agent, WinDivertAgentClient):
                self.agent.apply_filter(template_id=template.template_id, generation=generation,
                                        fixture_id=template.fixture_id,
                                        ttl_s=request.ttl_s if request.ttl_s is not None else 60,
                                        attestation=self._attestations[template.guest_id])
            else:
                self.agent.apply_filter(template_id=template.template_id, generation=generation,
                                        fixture_id=template.fixture_id)
            return self.readback(desired, request=request, path_key=path_key, generation=generation)
        except NetworkFaultError:
            raise
        except Exception as exc:
            raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc

    def readback(
        self, desired: dict, *, request: FaultRequest, path_key: str, generation: int,
        baseline: dict[str, Any] | None = None,
    ) -> dict:
        template = self._template_for(request.desired, path_key)
        try:
            if isinstance(self.agent, WinDivertAgentClient):
                value = self.agent.read_filter(template_id=template.template_id, generation=generation,
                                               ttl_s=request.ttl_s if request.ttl_s is not None else 60,
                                               attestation=self._attestations[template.guest_id])
            else:
                value = self.agent.read_filter(template_id=template.template_id, generation=generation)
        except Exception as exc:
            raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc
        installed = bool(value.get("installed"))
        state = STATE_APPLIED if installed and value.get("generation") == generation else (
            STATE_UNKNOWN if installed else STATE_CLEARED
        )
        return {"state": state, "template_id": template.template_id, "guest_id": template.guest_id,
                "pass_through": bool(value.get("pass_through", not installed)),
                "generation": value.get("generation")}

    def clear(self, desired: dict, *, request: FaultRequest, path_key: str, generation: int) -> dict:
        template = self._template_for(request.desired, path_key)
        try:
            if isinstance(self.agent, WinDivertAgentClient):
                self.agent.clear_filter(template_id=template.template_id, generation=generation,
                                        fixture_id=template.fixture_id,
                                        attestation=self._attestations[template.guest_id])
            else:
                self.agent.clear_filter(template_id=template.template_id, generation=generation)
        except Exception as exc:
            raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc
        return {"state": STATE_CLEARED, "template_id": template.template_id,
                "guest_id": template.guest_id, "pass_through": True, "generation": None}


class NetworkFaultService:
    """Shared readback-first lifecycle for all network-fault backends."""

    def __init__(self, cfg: Config, *, backends: Mapping[str, Any]) -> None:
        self.cfg = cfg
        self.backends = dict(backends)

    def _store(self) -> statestore.Store:
        return statestore.store_for(self.cfg)

    def _profile(self, row: dict[str, Any]) -> NetworkFaultProfile:
        def obj(key: str) -> dict[str, Any]:
            try:
                value = json.loads(row.get(key) or "{}")
            except (TypeError, json.JSONDecodeError):
                value = {}
            return value if isinstance(value, dict) else {}
        return NetworkFaultProfile(
            profile_id=str(row["profile_id"]), backend_id=str(row["backend_id"]),
            vm_key=str(row["vm_key"]), path_key=str(row["path_key"]), owner=str(row["owner"]),
            generation=int(row["generation"]), ttl_s=int(row["ttl_s"]), expires_at=float(row["expires_at"]),
            baseline=obj("baseline_json"), desired=obj("desired_json"), effective=obj("effective_json"),
            state=str(row["state"]), acknowledged=bool(row["acknowledged"]),
        )

    def status(self, *, backend_id: str = "", vm_key: str = "") -> list[NetworkFaultProfile]:
        return [self._profile(r) for r in self._store().profile_list(backend_id=backend_id, vm_key=vm_key)]

    def _lifecycle_held(self, vm_key: str, owner: str) -> bool:
        store = self._store()
        now = store.now()
        rows = store.lease_candidates_by_vm(vm_key, now, owner)
        return any(str(r[4]) == "lifecycle" for r in rows)

    @staticmethod
    def _resolve_guest_profile_key(
        store: statestore.Store, backend_id: str, path_key: str,
    ) -> str:
        marker = ":guest:"
        if backend_id != WinDivertBackend.backend_id or marker not in path_key:
            return path_key
        prefix, request_guest = path_key.split(marker, 1)
        guest_id = request_guest.split(":", 1)[0]
        matches = []
        for row in store.profile_list(backend_id=backend_id):
            stored_key = str(row["path_key"])
            if marker not in stored_key:
                continue
            stored_prefix, stored_guest_path = stored_key.split(marker, 1)
            stored_guest = stored_guest_path.split(":", 1)[0]
            if stored_prefix == prefix and stored_guest.lower() == guest_id.lower():
                matches.append(row)
        if len(matches) > 1:
            live_matches = [row for row in matches if str(row["state"]) != STATE_CLEARED]
            if len(live_matches) == 1:
                return str(live_matches[0]["path_key"])
            raise NetworkFaultConflict(
                "guest network-fault profile identity is ambiguous", reason="conflict")
        return str(matches[0]["path_key"]) if matches else path_key

    def _path_lease(self, path_key: str, owner: str, ttl_s: int, *, lease_key: str = "") -> str:
        try:
            return leases.acquire(
                self.cfg, lease_key or path_key, [SCOPE], owner, ttl_s=ttl_s)[0].lease_id
        except leases.LeaseConflict as exc:
            raise NetworkFaultConflict("network fault path lease is held", reason="conflict") from exc

    def _release_lease(self, lease_id: str, owner: str) -> None:
        if lease_id:
            try:
                leases.release(self.cfg, lease_id, owner)
            except leases.LeaseError:
                pass

    @staticmethod
    def _canonicalize_vm_key(vm_key: str) -> str:
        return _canonical_vm_key(vm_key)

    @staticmethod
    def _profile_matches_vm(profile: NetworkFaultProfile, vm_key: str) -> bool:
        # Issue #180 AC3: removal-reconcile must process profiles whose
        # stored vm_key diverges from the caller's hint instead of silently
        # skipping them. A stored key matches canonically (case/whitespace
        # normalized), and a guest row with an EMPTY stored key (a
        # guest-scoped apply that omitted the VM target) is resolved from
        # the path key's ":guest:" segment (windivert:guest:<guest_id>)
        # case-insensitively. The aggregate then reflects the profile's
        # real state, never a false CLEAN with a live profile.
        if NetworkFaultService._canonicalize_vm_key(profile.vm_key) == vm_key:
            return True
        marker = ":guest:"
        if marker in profile.path_key:
            guest = profile.path_key.split(marker, 1)[1].split(":", 1)[0]
            if NetworkFaultService._canonicalize_vm_key(guest) == vm_key:
                return True
        return False

    def apply(self, request: FaultRequest) -> NetworkFaultProfile:
        policy.require_destructive(self.cfg, CATEGORY, request.confirm, "apply network fault profile")
        backend = self.backends.get(request.backend_id)
        if backend is None:
            raise NetworkFaultDenied("backend is not registered", reason="unknown_backend")
        path_kind = getattr(backend, "path_kind", "vm")
        request = replace(request, vm_key=self._canonicalize_vm_key(request.vm_key))
        if path_kind == "vm" and not request.vm_key:
            raise NetworkFaultInvalid("a VM-scoped backend requires a VM target", reason="invalid_target")
        if path_kind == "vm" and self._lifecycle_held(request.vm_key, request.owner):
            raise NetworkFaultConflict("lifecycle lease blocks network fault work", reason="conflict")
        ttl_s = request.ttl_s if request.ttl_s is not None else self.cfg.leases.default_ttl_s
        if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or ttl_s <= 0 or ttl_s > self.cfg.leases.max_ttl_s:
            raise NetworkFaultInvalid("ttl_s is outside the configured range", reason="invalid_bounds")
        if request.backend_id == WinDivertBackend.backend_id and ttl_s > 3600:
            raise NetworkFaultInvalid("windivert ttl_s must not exceed 3600 seconds", reason="invalid_bounds")
        request = replace(request, ttl_s=ttl_s)
        validated = backend.validate(dict(request.desired), request=request)
        if path_kind != "vm":
            # Issue #180 AC3 (review R4, post-publication round 4): the
            # attestation authorizes the TEMPLATE's guest while a caller-
            # supplied VM hint would persist a DIFFERENT identity — apply,
            # clear and reconcile must authorize ONE canonical guest. Reject
            # a nonempty hint that does not match the validated guest from
            # the path key; an omitted hint stays empty (the documented
            # reachable population — reconcile resolves it from the path
            # segment).
            marker = ":guest:"
            if marker in validated.path_key:
                template_guest = self._canonicalize_vm_key(
                    validated.path_key.split(marker, 1)[1].split(":", 1)[0])
                if request.vm_key and request.vm_key != template_guest:
                    raise NetworkFaultInvalid(
                        "the supplied VM reference does not match the guest "
                        "template's attested guest identity",
                        reason="invalid_target")
            # A guest-scoped apply gets the same early lifecycle gate a
            # VM-scoped apply gets: resolve the VM from the validated path
            # key (the ":guest:" segment names the VM; listener keys resolve
            # to "" and stay unfenced by design) and refuse while a lifecycle
            # lease is held on that VM — before any lease attempt or durable
            # write.
            gate_vm = leases.path_vm_identity(validated.path_key)
            if gate_vm and self._lifecycle_held(gate_vm, request.owner):
                raise NetworkFaultConflict(
                    "lifecycle lease blocks network fault work", reason="conflict")
        native_shared = (
            request.backend_id == NativeBandwidthBackend.backend_id and validated.shared)
        lease_key = f"native_hyperv_bandwidth:vm:{request.vm_key}" if native_shared else ""
        lease_id = ""
        try:
            store = self._store()
            with store.transaction():
                validated = replace(
                    validated,
                    path_key=self._resolve_guest_profile_key(
                        store, request.backend_id, validated.path_key),
                )
                lease_id = self._path_lease(
                    validated.path_key, request.owner, ttl_s, lease_key=lease_key)
                existing = store.profile_by_path(request.backend_id, validated.path_key)
                if existing and existing["state"] != STATE_CLEARED and existing["owner"] != request.owner and not request.acknowledge:
                    raise NetworkFaultConflict("shared network-fault path is occupied", reason="conflict")
                if existing and existing["quarantine"]:
                    raise NetworkFaultConflict("network-fault path is quarantined", reason="conflict")
                # The shared-VM exclusivity is decided INSIDE the claim's own store
                # transaction, so the check and the claim are one serialized
                # read/write pair whoever the owner is.  It cannot ride on the
                # lease: the lease's conflict probe deliberately excludes the
                # caller's OWN leases, so two concurrent operations from the same
                # owner never see one another.
                claim = store.profile_claim_path(
                    request.backend_id, validated.path_key, owner=request.owner,
                    acknowledge=request.acknowledge, expected_generation=None, purpose="apply",
                    vm_key=request.vm_key, ttl_s=ttl_s, exclusive_vm=native_shared,
                )
            profile_id = str(claim["profile_id"])
            generation = int(claim["generation"])
            baseline = json.loads(claim.get("baseline_json") or "{}")
            prior_generation = int(claim.get("prior_generation", 0))
            prior_effect = json.loads(claim.get("prior_effect_json") or "{}")
            if prior_generation and prior_effect:
                prior_desired = claim.get("prior_desired") or validated.desired
                try:
                    old_check = backend.readback(prior_desired, request=request,
                                                 path_key=validated.path_key, generation=prior_generation,
                                                 baseline=baseline)
                    if old_check.get("state") != STATE_CLEARED:
                        backend.clear({"effective": prior_effect, "baseline": baseline}, request=request,
                                      path_key=validated.path_key, generation=prior_generation)
                        old_check = backend.readback(prior_desired, request=request,
                                                     path_key=validated.path_key, generation=prior_generation,
                                                     baseline=baseline)
                except NetworkFaultUnknown:
                    old_check = {"state": STATE_UNKNOWN}
                if old_check.get("state") != STATE_CLEARED:
                    self._store().profile_finalize(
                        profile_id, claim["claim_id"], generation, STATE_UNKNOWN,
                        desired=prior_desired, baseline=baseline, effective={"state": STATE_UNKNOWN},
                        expires_at=self._store().now() + ttl_s, quarantine=True, preserve_prior=True,
                    )
                    raise NetworkFaultUnknown("prior network fault could not be verified cleared", reason="unreachable")
            try:
                baseline_adapter_id = baseline.get("adapter_id")
                desired_adapter_id = validated.desired.get("adapter_id")
                if not baseline or (
                        baseline_adapter_id is not None
                        and desired_adapter_id != baseline_adapter_id):
                    # Shared native VMs are refused cross-adapter before claim; keep
                    # re-capture as defence-in-depth for retained mismatched baselines.
                    baseline = backend.baseline(
                        validated.desired, request=request, path_key=validated.path_key)
                self._store().profile_update_intent(profile_id, claim["claim_id"], owner=request.owner,
                    generation=generation, vm_key=request.vm_key, ttl_s=ttl_s,
                    desired=validated.desired, baseline=baseline, expires_at=self._store().now() + ttl_s,
                    acknowledged=request.acknowledge)
                backend.apply(validated.desired, request=request, path_key=validated.path_key, generation=generation)
                effective = backend.readback(validated.desired, request=request, path_key=validated.path_key, generation=generation)
            except NetworkFaultUnknown:
                effective = {"state": STATE_UNKNOWN}
            state = str(effective.get("state", STATE_UNKNOWN))
            if state not in (STATE_APPLIED, STATE_PARTIAL, STATE_CLEARED, STATE_UNKNOWN):
                state = STATE_UNKNOWN
                effective = {"state": STATE_UNKNOWN}
            self._store().profile_finalize(profile_id, claim["claim_id"], generation, state,
                                           desired=validated.desired, baseline=baseline, effective=effective,
                                           expires_at=self._store().now() + ttl_s, quarantine=state == STATE_UNKNOWN)
            row = self._store().profile_by_path(request.backend_id, validated.path_key)
            assert row is not None
            return self._profile(row)
        except statestore.ProfileConflict as exc:
            raise NetworkFaultConflict(str(exc), reason="conflict") from exc
        except (leases.LeaseConflict, statestore.StateStoreError) as exc:
            if isinstance(exc, NetworkFaultError):
                raise
            if isinstance(exc, statestore.ExpiredProfileReservation):
                # The failed apply transaction also rolls back the lease. Persist
                # only the quarantine now, outside that transaction, so refusal
                # leaves no live path lease behind.
                store.profile_quarantine_expired_reservation(
                    request.backend_id, validated.path_key)
            raise NetworkFaultConflict("network-fault path claim conflicted", reason="conflict") from exc
        finally:
            self._release_lease(lease_id, request.owner)

    def _mutate_recovery(self, backend_id: str, path_key: str, *, owner: str, generation: int,
                         confirm: bool, purpose: str) -> NetworkFaultProfile:
        if purpose == "clear":
            policy.require_destructive(self.cfg, CATEGORY, confirm, "clear network fault profile")
        store = self._store()
        with store.transaction():
            path_key = self._resolve_guest_profile_key(store, backend_id, path_key)
            row = store.profile_by_path(backend_id, path_key)
        if row is None:
            raise NetworkFaultConflict("network-fault profile is not owned", reason="not_owner")
        if row["owner"] != owner:
            raise NetworkFaultConflict("network-fault profile is not owned", reason="not_owner")
        if int(row["generation"]) != generation:
            raise NetworkFaultConflict("network-fault generation is stale", reason="stale_generation")
        backend = self.backends.get(backend_id)
        if backend is None:
            raise NetworkFaultDenied("backend is not registered", reason="unknown_backend")
        ttl_s = int(row["ttl_s"])
        shared_native = (
            backend_id == NativeBandwidthBackend.backend_id
            and _canonical_vm_key(str(row["vm_key"])) in getattr(backend, "shared_vms", ()))
        lease_key = (
            # Review R2 (round 2): the shared-native lease key is the
            # CANONICAL identity — a legacy padded/mixed-case stored row must
            # take the same VM-level lease as newly canonicalized applies,
            # never a second lease key derived from its raw stored spelling.
            f"native_hyperv_bandwidth:vm:{_canonical_vm_key(str(row['vm_key']))}"
            if shared_native else "")
        lease_id = self._path_lease(path_key, owner, ttl_s, lease_key=lease_key)
        try:
            claim = self._store().profile_claim_path(backend_id, path_key, owner=owner,
                acknowledge=False, expected_generation=generation, purpose=purpose,
                vm_key=str(row["vm_key"]), ttl_s=ttl_s)
            profile = self._profile(row)
            prior_generation = int(claim.get("prior_generation", 0))
            prior_desired = claim.get("prior_desired") or profile.desired
            request = FaultRequest(backend_id, profile.vm_key, owner, profile.desired, confirm=True, ttl_s=ttl_s)
            prior_resolved = False
            try:
                recovery_desired = profile.desired
                recovery_generation = generation
                recovery_kwargs = (
                    {"baseline": profile.baseline}
                    if backend_id == NativeBandwidthBackend.backend_id else {}
                )
                observed = backend.readback(
                    recovery_desired, request=request, path_key=path_key,
                    generation=recovery_generation,
                    **recovery_kwargs,
                )
                if (purpose in ("clear", "expire") and prior_generation
                        and backend_id != NativeBandwidthBackend.backend_id):
                    current_cleared = observed.get("state") == STATE_CLEARED
                    prior_cleared = False
                    prior_effect = json.loads(claim.get("prior_effect_json") or "{}")
                    if observed.get("state") in (STATE_APPLIED, STATE_PARTIAL):
                        backend.clear(
                            {"effective": observed, "baseline": profile.baseline},
                            request=request, path_key=path_key, generation=generation,
                        )
                        current_verified = backend.readback(
                            profile.desired, request=request, path_key=path_key,
                            generation=generation, **recovery_kwargs,
                        )
                        current_cleared = current_verified.get("state") == STATE_CLEARED
                    elif observed.get("state") != STATE_CLEARED:
                        effective = {"state": STATE_UNKNOWN}
                    if observed.get("state") in (STATE_APPLIED, STATE_PARTIAL, STATE_CLEARED):
                        prior_observed = backend.readback(
                            prior_desired, request=request, path_key=path_key,
                            generation=prior_generation, **recovery_kwargs,
                        )
                        prior_cleared = prior_observed.get("state") == STATE_CLEARED
                        if prior_observed.get("state") in (STATE_APPLIED, STATE_PARTIAL):
                            backend.clear(
                                {"effective": prior_effect, "baseline": profile.baseline},
                                request=request, path_key=path_key, generation=prior_generation,
                            )
                            prior_verified = backend.readback(
                                prior_desired, request=request, path_key=path_key,
                                generation=prior_generation, **recovery_kwargs,
                            )
                            prior_cleared = prior_verified.get("state") == STATE_CLEARED
                    elif observed.get("state") == STATE_UNKNOWN:
                        prior_observed = backend.readback(
                            prior_desired, request=request, path_key=path_key,
                            generation=prior_generation, **recovery_kwargs,
                        )
                        prior_identified = (
                            prior_observed.get("state") in (STATE_APPLIED, STATE_PARTIAL)
                            and prior_observed.get("generation") == prior_generation
                        )
                        prior_cleared = prior_observed.get("state") == STATE_CLEARED
                        if prior_identified:
                            backend.clear(
                                {"effective": prior_effect, "baseline": profile.baseline},
                                request=request, path_key=path_key, generation=prior_generation,
                            )
                            prior_verified = backend.readback(
                                prior_desired, request=request, path_key=path_key,
                                generation=prior_generation, **recovery_kwargs,
                            )
                            prior_cleared = prior_verified.get("state") == STATE_CLEARED
                        if prior_cleared:
                            current_verified = backend.readback(
                                profile.desired, request=request, path_key=path_key,
                                generation=generation, **recovery_kwargs,
                            )
                            current_cleared = current_verified.get("state") == STATE_CLEARED
                            effective = (
                                {**current_verified, "state": STATE_CLEARED}
                                if current_cleared else {"state": STATE_UNKNOWN}
                            )
                        if not prior_cleared:
                            effective = {"state": STATE_UNKNOWN}
                    prior_resolved = current_cleared and prior_cleared
                    effective = (
                        {**observed, "state": STATE_CLEARED}
                        if prior_resolved and observed.get("state") != STATE_UNKNOWN
                        else effective if observed.get("state") == STATE_UNKNOWN
                        else {"state": STATE_UNKNOWN}
                    )
                elif prior_generation and backend_id == NativeBandwidthBackend.backend_id:
                    if observed.get("state") in (STATE_APPLIED, STATE_PARTIAL):
                        backend.clear(
                            {"effective": observed, "baseline": profile.baseline},
                            request=request, path_key=path_key, generation=generation,
                        )
                    elif observed.get("state") != STATE_CLEARED:
                        effective = {"state": STATE_UNKNOWN}
                    if observed.get("state") in (STATE_APPLIED, STATE_PARTIAL, STATE_CLEARED):
                        effective = backend.readback(
                            prior_desired, request=request, path_key=path_key,
                            generation=prior_generation, **recovery_kwargs,
                        )
                        if effective.get("state") != STATE_CLEARED:
                            effective = {**effective, "state": STATE_UNKNOWN}
                elif purpose == "reconcile" and prior_generation:
                    recovery_desired = prior_desired
                    recovery_generation = prior_generation
                    observed = backend.readback(
                        recovery_desired, request=request, path_key=path_key,
                        generation=recovery_generation,
                    )
                    if observed.get("state") not in (STATE_APPLIED, STATE_PARTIAL, STATE_CLEARED):
                        effective = {"state": STATE_UNKNOWN}
                    else:
                        prior_effect = json.loads(claim.get("prior_effect_json") or "{}")
                        prior_cleared = observed.get("state") == STATE_CLEARED
                        if not prior_cleared:
                            backend.clear({"effective": prior_effect, "baseline": profile.baseline},
                                          request=request, path_key=path_key,
                                          generation=prior_generation)
                            verified = backend.readback(
                                recovery_desired, request=request, path_key=path_key,
                                generation=prior_generation,
                            )
                            prior_cleared = verified.get("state") == STATE_CLEARED
                        if prior_cleared:
                            current_observed = backend.readback(
                                profile.desired, request=request, path_key=path_key,
                                generation=generation,
                            )
                            if current_observed.get("state") in (STATE_APPLIED, STATE_PARTIAL,
                                                                   STATE_CLEARED):
                                effective = current_observed
                            else:
                                effective = {**current_observed, "state": STATE_UNKNOWN}
                            prior_resolved = current_observed.get("state") in (
                                STATE_APPLIED, STATE_PARTIAL, STATE_CLEARED)
                        else:
                            effective = {"state": STATE_UNKNOWN}
                elif observed.get("state") == STATE_CLEARED:
                    if profile.state == STATE_CLEARED and purpose == "reconcile":
                        effective = {**observed, "state": STATE_UNKNOWN}
                    else:
                        effective = {**observed, "state": STATE_CLEARED}
                elif purpose == "reconcile":
                    effective = observed
                else:
                    # Recovery of an interrupted takeover first verifies and
                    # unwinds the retained prior generation/effect.
                    if int(claim.get("prior_generation", 0)):
                        prior_resolved = False
                        prior_effect = json.loads(claim.get("prior_effect_json") or "{}")
                        prior_desired = claim.get("prior_desired") or profile.desired
                        prior_generation = int(claim["prior_generation"])
                        prior_observed = backend.readback(
                            prior_desired, request=request, path_key=path_key,
                            generation=prior_generation,
                            **({"baseline": profile.baseline}
                               if backend_id == NativeBandwidthBackend.backend_id else {}),
                        )
                        if prior_observed.get("state") not in (STATE_APPLIED, STATE_PARTIAL, STATE_CLEARED):
                            effective = {"state": STATE_UNKNOWN}
                        elif prior_observed.get("state") != STATE_CLEARED:
                            backend.clear({"effective": prior_effect, "baseline": profile.baseline},
                                          request=request, path_key=path_key, generation=prior_generation)
                            verified = backend.readback(
                                prior_desired, request=request, path_key=path_key,
                                generation=prior_generation,
                                **recovery_kwargs,
                            )
                            effective = verified if verified.get("state") == STATE_CLEARED else {"state": STATE_UNKNOWN}
                            prior_resolved = verified.get("state") == STATE_CLEARED
                        else:
                            effective = prior_observed
                            prior_resolved = True
                    elif observed.get("state") in (STATE_APPLIED, STATE_PARTIAL):
                        # Native clear restores the first captured baseline; the
                        # other backends remove only the active generation's effect.
                        backend.clear({"effective": observed, "baseline": profile.baseline}, request=request,
                                      path_key=path_key, generation=generation)
                        effective = backend.readback(
                            profile.desired, request=request, path_key=path_key,
                            generation=generation, **({"baseline": profile.baseline}
                                                      if backend_id == NativeBandwidthBackend.backend_id else {}),
                        )
                        if effective.get("state") != STATE_CLEARED:
                            effective = {**effective, "state": STATE_UNKNOWN}
                    else:
                        # Unreadable state does not authorize a blind mutation.
                        effective = {"state": STATE_UNKNOWN}
            except NetworkFaultInvalid:
                self._store().profile_finalize(
                    profile.profile_id, claim["claim_id"], generation, STATE_UNKNOWN,
                    desired=profile.desired, baseline=profile.baseline,
                    effective={"state": STATE_UNKNOWN, "reason": "template_removed"},
                    expires_at=profile.expires_at, quarantine=True,
                    preserve_prior=bool(claim.get("prior_generation")),
                )
                result = self._store().profile_get(profile.profile_id)
                assert result is not None
                return self._profile(result)
            except NetworkFaultUnknown:
                effective = {"state": STATE_UNKNOWN}
            state = str(effective.get("state", STATE_UNKNOWN))
            quarantine = state == STATE_UNKNOWN
            self._store().profile_finalize(profile.profile_id, claim["claim_id"], generation, state,
                desired=profile.desired, baseline=profile.baseline, effective=effective,
                expires_at=profile.expires_at,
                quarantine=quarantine or (purpose == "reconcile" and state not in (STATE_APPLIED, STATE_CLEARED)) or (bool(claim.get("prior_generation")) and not prior_resolved and state != STATE_CLEARED),
                preserve_prior=bool(claim.get("prior_generation")) and not prior_resolved and state != STATE_CLEARED)
            result = self._store().profile_get(profile.profile_id)
            assert result is not None
            return self._profile(result)
        except statestore.ProfileConflict as exc:
            raise NetworkFaultConflict(str(exc), reason="conflict") from exc
        except (leases.LeaseConflict, statestore.StateStoreError) as exc:
            # A profile another caller is mutating RIGHT NOW carries a live
            # store reservation.  That is expected contention, not a failure of
            # this recovery: it is reported as the domain's own conflict, so
            # every per-profile handler SKIPS this profile and the next sweep
            # retries it.  Letting the store's error escape would terminate
            # the watchdog and strand the other profiles.
            if isinstance(exc, NetworkFaultError):
                raise
            raise NetworkFaultConflict("network-fault path claim conflicted", reason="conflict") from exc
        finally:
            self._release_lease(lease_id, owner)

    def clear(self, *, backend_id: str, path_key: str, owner: str, generation: int, confirm: bool) -> NetworkFaultProfile:
        return self._mutate_recovery(backend_id, path_key, owner=owner, generation=generation,
                                     confirm=confirm, purpose="clear")

    def reconcile_profile(self, *, backend_id: str, path_key: str) -> NetworkFaultProfile | None:
        store = self._store()
        with store.transaction():
            path_key = self._resolve_guest_profile_key(store, backend_id, path_key)
            row = store.profile_by_path(backend_id, path_key)
        if row is None:
            return None
        return self._mutate_recovery(backend_id, path_key, owner=str(row["owner"]),
                                     generation=int(row["generation"]), confirm=False, purpose="reconcile")

    def expire(self, *, snapshot: list[NetworkFaultProfile] | None = None) -> list[NetworkFaultProfile]:
        candidates = snapshot if snapshot is not None else self.status()
        touched: list[NetworkFaultProfile] = []
        now = self._store().now()
        for profile in candidates:
            current = self._store().profile_by_path(profile.backend_id, profile.path_key)
            if current is None or current["owner"] != profile.owner or int(current["generation"]) != profile.generation:
                continue
            if current["state"] == STATE_CLEARED:
                continue
            if profile.expires_at > now and not current.get("quarantine"):
                continue
            try:
                updated = self._mutate_recovery(profile.backend_id, profile.path_key,
                    owner=profile.owner, generation=profile.generation, confirm=False, purpose="expire")
                touched.append(updated)
            except NetworkFaultError as exc:
                _LOGGER.warning(
                    "network-fault expiry recovery failed backend=%s path=%s: %s",
                    profile.backend_id, profile.path_key, _error_text(exc),
                )
                continue
            except sqlite3.Error as exc:
                _LOGGER.warning(
                    "network-fault expiry recovery failed backend=%s path=%s: %s",
                    profile.backend_id, profile.path_key, _error_text(exc),
                )
                continue
        return touched

    def reconcile(self, vm_guid: str) -> str:
        vm_key = self._canonicalize_vm_key(vm_guid)
        rows = [p for p in self.status() if self._profile_matches_vm(p, vm_key)]
        if not rows:
            return agent_isolation.CLEAN
        unresolved = False
        for profile in rows:
            if profile.state == STATE_CLEARED:
                continue
            try:
                updated = self.reconcile_profile(backend_id=profile.backend_id, path_key=profile.path_key)
            except NetworkFaultError:
                unresolved = True
                continue
            if updated is None or updated.state == STATE_UNKNOWN:
                unresolved = True
            elif updated.state in (STATE_APPLIED, STATE_PARTIAL):
                return agent_isolation.PENDING
        return agent_isolation.UNKNOWN if unresolved else agent_isolation.CLEAN


class _JsonControlClient:
    def __init__(self, base_url: str, auth_env: str = "", *, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.auth_env = auth_env
        self.timeout = timeout

    def request(self, path: str, payload: dict[str, Any] | None = None, method: str = "POST") -> Any:
        headers = {"Content-Type": "application/json"}
        if self.auth_env:
            bearer = os.environ.get(self.auth_env, "")
            if not bearer:
                raise NetworkFaultUnknown("control endpoint credential is unavailable", reason="unreachable")
            headers["Authorization"] = f"Bearer {bearer}"
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                body = response.read()
            return json.loads(body.decode("utf-8")) if body else {}
        except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
            raise NetworkFaultUnknown(_error_text(exc), reason="unreachable") from exc


class NetemRouterClient(_JsonControlClient):
    def write(self, *, path_id: str, direction: str, impairment: dict, generation: int) -> Any:
        return self.request("/v1/netem/apply", {"path_id": path_id, "direction": direction,
                            "impairment": impairment, "generation": generation})

    def read(self, *, path_id: str, direction: str) -> dict:
        return self.request("/v1/netem/read", {"path_id": path_id, "direction": direction})

    def delete(self, *, path_id: str, direction: str, generation: int) -> Any:
        return self.request("/v1/netem/clear", {"path_id": path_id, "direction": direction,
                            "generation": generation})


class ToxiproxyControlClient(_JsonControlClient):
    def apply_toxic(self, *, proxy_id: str, toxic: dict, generation: int) -> Any:
        return self.request(f"/v1/proxies/{proxy_id}/toxics", {"toxic": toxic, "generation": generation})

    def read_proxy(self, *, proxy_id: str) -> dict:
        return self.request(f"/v1/proxies/{proxy_id}", method="GET")

    def remove_toxic(self, *, proxy_id: str, toxic_name: str, generation: int) -> Any:
        return self.request(f"/v1/proxies/{proxy_id}/toxics/remove",
                            {"toxic_name": toxic_name, "generation": generation})


class NativeBandwidthHost:
    """PowerShell Direct host adapter for bandwidth cap inventory/read/write."""

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    def _run(self, script: str) -> Any:
        policy.require_category(self.cfg, CATEGORY, "access native network-fault host")
        result = pswindows.run_ps(script, timeout_s=60)
        if not result.ok():
            raise NetworkFaultUnknown("Hyper-V bandwidth command failed", reason="unreachable")
        try:
            return json.loads(result.stdout or "{}")
        except json.JSONDecodeError as exc:
            raise NetworkFaultUnknown("Hyper-V returned invalid bandwidth data", reason="unreachable") from exc

    def adapters(self, vm_key: str) -> list[dict]:
        script = "$vm = Get-VM -Id " + pswindows.ps_quote(vm_key) + " -ErrorAction Stop; @(Get-VMNetworkAdapter -VM $vm | ForEach-Object { [pscustomobject]@{adapter_id=[string]$_.Id; name=[string]$_.Name; is_management_os=$false} }) | ConvertTo-Json -Compress"
        data = self._run(script)
        return data if isinstance(data, list) else ([data] if data else [])

    def read_bandwidth(self, vm_key: str, adapter_id: str) -> dict:
        # Review R1 (round 1): read the EFFECTIVE cap from BandwidthSetting, not
        # the raw MaximumBandwidth property. Set-VMNetworkAdapter
        # -MaximumBandwidth writes BandwidthSetting.MaximumBandwidth; the raw
        # property reads back null after an apply, so a service-level clear could
        # not observe the cap and never reset it. BandwidthSetting is the
        # authoritative effective value and restores the clear path.
        script = ("$vm = Get-VM -Id " + pswindows.ps_quote(vm_key) + " -ErrorAction Stop; "
                  "$a = Get-VMNetworkAdapter -VM $vm | Where-Object { $_.Id -eq " + pswindows.ps_quote(adapter_id) + " }; "
                  "[pscustomobject]@{bits_per_s=$a.BandwidthSetting.MaximumBandwidth} | ConvertTo-Json -Compress")
        return self._run(script)

    def write_bandwidth(self, vm_key: str, adapter_id: str, bits_per_s: int | None) -> dict:
        cap = 0 if bits_per_s is None else bits_per_s
        script = "$vm = Get-VM -Id " + pswindows.ps_quote(vm_key) + " -ErrorAction Stop; $a = Get-VMNetworkAdapter -VM $vm | Where-Object { $_.Id -eq " + pswindows.ps_quote(adapter_id) + " }; Set-VMNetworkAdapter -VMNetworkAdapter $a -MaximumBandwidth " + str(cap) + " -ErrorAction Stop; '{}'"
        return self._run(script)


class WinDivertAgentClient:
    """Authenticated adapter for a provisioned local guest-agent command."""

    def __init__(self, transport: Any) -> None:
        self.transport = transport

    def attestation(self, *, template_id: str = "") -> dict:
        return self.transport.call("attestation", {"template_id": template_id})

    def apply_filter(self, *, template_id: str, generation: int, fixture_id: str,
                     ttl_s: int = 60, attestation: dict[str, Any] | None = None) -> dict:
        return self.transport.call("apply_filter", {"template_id": template_id, "generation": generation,
                                                    "fixture_id": fixture_id, "ttl_s": ttl_s,
                                                    "attestation": attestation or {}})

    def read_filter(self, *, template_id: str, generation: int, ttl_s: int = 60,
                    attestation: dict[str, Any] | None = None) -> dict:
        return self.transport.call("read_filter", {"template_id": template_id, "generation": generation,
                                                   "ttl_s": ttl_s, "attestation": attestation or {}})

    def clear_filter(self, *, template_id: str, generation: int, fixture_id: str = "",
                     attestation: dict[str, Any] | None = None) -> dict:
        return self.transport.call("clear_filter", {"template_id": template_id, "generation": generation,
                                                    "fixture_id": fixture_id, "attestation": attestation or {}})

def watchdog_main() -> int:
    """Run the independent network-fault expiry and reconciliation loop."""
    from . import auditlog, credentials

    cfg = Config.load()
    credentials.init(cfg)
    pswindows.init(cfg, credentials.redact)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    _LOGGER.setLevel(logging.INFO)
    auditlog.init(cfg)
    service = build_service(cfg)
    interval = max(1, int(cfg.network_fault.watchdog_interval_s))
    while True:
        # The watchdog owns expiry and reconciliation from durable state, so it
        # must OUTLIVE a profile it cannot recover right now.  A profile that
        # another caller is mutating (its store reservation is live), or one
        # whose recovery fails, is SKIPPED for this sweep and retried by the
        # next one; it must never terminate the watchdog or stop the other
        # profiles from being recovered.
        try:
            expired = service.expire()
            for profile in expired:
                _LOGGER.info(
                    "network-fault watchdog expire finalized backend=%s path=%s state=%s",
                    profile.backend_id, profile.path_key, profile.state,
                )
                if profile.state == STATE_UNKNOWN:
                    _LOGGER.warning(
                        "network-fault watchdog quarantine set backend=%s path=%s",
                        profile.backend_id, profile.path_key,
                    )
        except (NetworkFaultError, statestore.StateStoreError, sqlite3.Error) as exc:
            _LOGGER.warning("network-fault watchdog expiry sweep failed: %s", _error_text(exc))
        try:
            candidates = service.status()
        except (NetworkFaultError, statestore.StateStoreError, sqlite3.Error) as exc:
            _LOGGER.warning("network-fault watchdog status sweep failed: %s", _error_text(exc))
            candidates = []
        for profile in candidates:
            if profile.state == STATE_CLEARED:
                continue
            try:
                updated = service.reconcile_profile(backend_id=profile.backend_id, path_key=profile.path_key)
                if updated is not None:
                    _LOGGER.info(
                        "network-fault watchdog reconcile finalized backend=%s path=%s state=%s",
                        updated.backend_id, updated.path_key, updated.state,
                    )
                    if updated.state == STATE_UNKNOWN:
                        _LOGGER.warning(
                            "network-fault watchdog quarantine set backend=%s path=%s",
                            updated.backend_id, updated.path_key,
                        )
            except (NetworkFaultError, statestore.StateStoreError, sqlite3.Error) as exc:
                _LOGGER.warning(
                    "network-fault watchdog reconcile failed backend=%s path=%s: %s",
                    profile.backend_id, profile.path_key, _error_text(exc),
                )
        time.sleep(interval)


def build_service(cfg: Config, *, environ: dict[str, str] | None = None) -> NetworkFaultService:
    """Build the configured backend set and register the cleanup provider."""
    env = dict(os.environ if environ is None else environ)
    manifest = cfg.network_fault
    backends: dict[str, Any] = {}

    def manifest_specs(
        section: str, specs: Mapping[str, Any], allowed: set[str],
        safe_defaults: Mapping[str, bool],
    ) -> dict[str, dict[str, Any]]:
        result: dict[str, dict[str, Any]] = {}
        for name, raw_spec in specs.items():
            if not isinstance(raw_spec, dict) or set(raw_spec) - allowed:
                raise NetworkFaultInvalid(
                    f"network_fault.{section}[{name!r}] contains invalid keys",
                    reason="invalid_bounds",
                )
            safety_flags = set(safe_defaults)
            if section == "windivert_templates":
                safety_flags.add("approved")
            if any(not isinstance(raw_spec[key], bool) for key in safety_flags if key in raw_spec):
                raise NetworkFaultInvalid(
                    f"network_fault.{section}[{name!r}] has invalid safety flags",
                    reason="invalid_bounds",
                )
            result[name] = {**safe_defaults, **raw_spec}
        return result

    if manifest.native_vms:
        backends[NativeBandwidthBackend.backend_id] = NativeBandwidthBackend(host=NativeBandwidthHost(cfg), shared_vms=manifest.native_vms)
    if manifest.routers:
        router_specs = manifest_specs(
            "routers", manifest.routers,
            {"management_nic", "data_interface", "egress_queues", "ipv4_covered",
             "ipv6_covered", "supported_impairments", "shared_path"},
            {"ipv4_covered": False, "ipv6_covered": False, "shared_path": False},
        )
        topologies = {name: RouterTopology(
            topology_id=name, management_nic=str(spec.get("management_nic", "")),
            data_interface=str(spec.get("data_interface", "")),
            egress_queues=dict(spec.get("egress_queues", {})),
            ipv4_covered=bool(spec["ipv4_covered"]), ipv6_covered=bool(spec["ipv6_covered"]),
            supported_impairments=tuple(spec.get("supported_impairments", ("delay", "loss", "rate", "reorder"))),
            shared_path=bool(spec["shared_path"])) for name, spec in router_specs.items()}
        router = NetemRouterClient(manifest.router_control_url, manifest.router_auth_env, timeout=manifest.guest_agent_timeout_s)
        backends["netem"] = NetemBackend(router=router, topologies=topologies)
    if manifest.toxiproxy_services:
        service_specs = manifest_specs(
            "toxiproxy_services", manifest.toxiproxy_services,
            {"proxy_id", "listener", "upstream", "protocol", "tls_passthrough",
             "supported_toxics", "shared_listener"},
            {"shared_listener": False},
        )
        services = {name: ToxiproxyService(service_id=name,
            proxy_id=str(spec.get("proxy_id", "")), listener=str(spec.get("listener", "")),
            upstream=str(spec.get("upstream", "")), protocol=str(spec.get("protocol", "tcp")),
            tls_passthrough=bool(spec.get("tls_passthrough", False)),
            supported_toxics=tuple(spec.get("supported_toxics", ("latency", "timeout", "bandwidth"))),
            shared_listener=bool(spec["shared_listener"]))
            for name, spec in service_specs.items()}
        proxy = ToxiproxyControlClient(manifest.toxiproxy_control_url, manifest.toxiproxy_auth_env)
        backends["toxiproxy"] = ToxiproxyBackend(proxy=proxy, services=services)
    if manifest.windivert_templates:
        template_specs = manifest_specs(
            "windivert_templates", manifest.windivert_templates,
            {"guest_id", "fixture_id", "bounded", "approved", "shared_guest"},
            {"bounded": False, "shared_guest": False},
        )
        templates = {name: WinDivertTemplate(template_id=name,
            guest_id=str(spec.get("guest_id", "")), fixture_id=str(spec.get("fixture_id", "")),
            bounded=bool(spec["bounded"]), approved=bool(spec.get("approved", False)),
            shared_guest=bool(spec["shared_guest"]))
            for name, spec in template_specs.items()}
        transport = _GuestTransport(cfg, manifest, env)
        backends["windivert"] = WinDivertBackend(agent=WinDivertAgentClient(transport), templates=templates)
    service = NetworkFaultService(cfg, backends=backends)
    if backends:
        agent_isolation.register_default_cleanup_provider(service)
    else:
        agent_isolation.clear_default_cleanup_provider()
    return service


class _GuestTransport:
    """Guest seam placeholder routed through the established PowerShell transport."""
    def __init__(self, cfg: Config, manifest: Any, environ: dict[str, str]) -> None:
        self.cfg = cfg
        self.manifest = manifest
        self.environ = environ
        self._attesting_template_id = ""

    @staticmethod
    def _attestation_digest(value: dict[str, Any]) -> str:
        fields = {key: value.get(key) for key in ("verified", "admin", "version", "guest_id", "sha256")}
        return json.dumps(fields, sort_keys=True, separators=(",", ":"))

    def _attest_guest(self, template_id: str) -> dict[str, Any]:
        return self.call("attestation", {"template_id": template_id})

    def call(self, method: str, values: dict[str, Any]) -> dict:
        from .guestexec import guest_run_ps

        template_id = values.get("template_id") or self._attesting_template_id
        if method == "attestation" and not template_id:
            candidates = list(self.manifest.windivert_templates)
            template_id = candidates[0] if candidates else ""
        template = self.manifest.windivert_templates.get(template_id, {}) if isinstance(template_id, str) else {}
        if method == "attestation":
            guest_id = str(template.get("guest_id", ""))
            if not guest_id:
                raise NetworkFaultDenied("guest target is not in the operator manifest", reason="not_allowlisted")
        else:
            guest_id = str(template.get("guest_id", ""))
            if not guest_id:
                raise NetworkFaultDenied("guest target is not in the operator manifest", reason="not_allowlisted")
        if method in {"apply_filter", "clear_filter"}:
            approved = template.get("approved") is True
            bounded = template.get("bounded") is True
            fixture_id = str(template.get("fixture_id", ""))
            if (not approved or not bounded or not fixture_id
                    or (method == "apply_filter" and values.get("fixture_id") != fixture_id)
                    or (method == "clear_filter" and values.get("fixture_id") != fixture_id)):
                raise NetworkFaultDenied("guest template is not approved and bounded", reason="not_allowlisted")
        if method != "attestation" and values.get("attestation"):
            supplied = values["attestation"]
            expected = self._attestation_digest(supplied)
            actual = self._attest_guest(template_id)
            if actual.get("verified") is not True or actual.get("admin") is not True or actual.get("version") != WinDivertBackend.REQUIRED_VERSION:
                raise NetworkFaultDenied("selected guest capability is not verified", reason="unsupported_capability")
            if expected != self._attestation_digest(actual):
                raise NetworkFaultDenied("selected guest attestation changed before mutation", reason="unsupported_capability")
        if method not in {"attestation", "apply_filter", "read_filter", "clear_filter", "pass_through", "watchdog"}:
            raise NetworkFaultInvalid("unknown managed guest method", reason="not_allowlisted")
        args = json.dumps(values, separators=(",", ":"))
        script = f"$agent = Join-Path $env:ProgramData 'HyperV-Mcp\\netfault_agent.ps1'; if (-not (Test-Path -LiteralPath $agent)) {{ throw 'managed network-fault agent is not installed' }}; & $agent -Method {pswindows.ps_quote(method)} -Payload {pswindows.ps_quote(args)}; if (-not $? -or ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0)) {{ throw 'managed network-fault agent failed' }}; $LASTEXITCODE = 0"
        vm_key = guest_id
        credential = credentials.resolve_guest(vm_name=vm_key, environ=self.environ)
        result = guest_run_ps(
            self.cfg, vm_id=vm_key, script=script,
            timeout_ms=int(self.manifest.guest_agent_timeout_s * 1000),
            elevated=True, confirm=True, cred=credential,
        )
        if not result.get("ok") or int(result.get("exit_code", 1)) != 0:
            raise NetworkFaultUnknown("managed guest agent call failed", reason="unreachable")
        try:
            value = json.loads(str(result.get("stdout", "") or "{}"))
        except json.JSONDecodeError as exc:
            raise NetworkFaultUnknown("managed guest agent returned invalid data", reason="unreachable") from exc
        if not isinstance(value, dict):
            raise NetworkFaultUnknown("managed guest agent returned invalid data", reason="unreachable")
        return value
