from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse


class ScopeError(ValueError):
    """Raised when a target cannot be normalized into a safe scope."""


class AssetScopeStatus(StrEnum):
    IN_SCOPE = "in_scope"
    CANDIDATE = "candidate"
    OUT_OF_SCOPE = "out_of_scope"


@dataclass(frozen=True)
class Target:
    raw: str
    normalized: str
    kind: str
    host: str
    scheme: str | None = None
    port: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Scope:
    target: Target
    mode: str = "broad"
    candidate_assets_enabled: bool = True
    active_testing_requires_in_scope: bool = True
    allowed_domains: tuple[str, ...] = field(default_factory=tuple)
    allowed_ips: tuple[str, ...] = field(default_factory=tuple)
    allowed_schemes: tuple[str, ...] = field(default_factory=tuple)
    allowed_ports: tuple[int, ...] = field(default_factory=tuple)
    max_depth: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target.to_dict(),
            "mode": self.mode,
            "candidate_assets_enabled": self.candidate_assets_enabled,
            "active_testing_requires_in_scope": self.active_testing_requires_in_scope,
            "allowed_domains": list(self.allowed_domains),
            "allowed_ips": list(self.allowed_ips),
            "allowed_schemes": list(self.allowed_schemes),
            "allowed_ports": list(self.allowed_ports),
            "port_policy": "any" if not self.allowed_ports else "restricted",
            "max_depth": self.max_depth,
        }


def build_scope(raw_target: str, safety_config: dict[str, Any]) -> Scope:
    target = normalize_target(raw_target)
    mode = str(safety_config.get("discovery_mode", "broad"))
    candidate_assets_enabled = bool(safety_config.get("candidate_assets_enabled", True))
    active_testing_requires_in_scope = bool(
        safety_config.get("active_testing_requires_in_scope", True)
    )
    allowed_schemes = unique_tuple(
        [str(item).lower() for item in safety_config.get("default_schemes", [])]
        + ([target.scheme] if target.scheme else [])
    )
    configured_ports = [int(item) for item in safety_config.get("default_ports", [])]
    allowed_ports = unique_tuple(
        configured_ports + ([target.port] if configured_ports and target.port else [])
    )
    raw_max_depth = safety_config.get("max_depth")
    max_depth = int(raw_max_depth) if raw_max_depth is not None else None

    allowed_domains: tuple[str, ...] = ()
    allowed_ips: tuple[str, ...] = ()
    if target.kind == "ip":
        allowed_ips = (target.host,)
    else:
        allowed_domains = (target.host,)

    return Scope(
        target=target,
        mode=mode,
        candidate_assets_enabled=candidate_assets_enabled,
        active_testing_requires_in_scope=active_testing_requires_in_scope,
        allowed_domains=allowed_domains,
        allowed_ips=allowed_ips,
        allowed_schemes=allowed_schemes,
        allowed_ports=allowed_ports,
        max_depth=max_depth,
    )


def normalize_target(raw_target: str) -> Target:
    raw = raw_target.strip()
    if not raw:
        raise ScopeError("Target cannot be empty.")

    parsed = urlparse(raw if "://" in raw else f"//{raw}", scheme="")
    if "://" in raw:
        if parsed.scheme not in {"http", "https"}:
            raise ScopeError(f"Unsupported target scheme: {parsed.scheme}")
        if not parsed.hostname:
            raise ScopeError(f"Target URL is missing a host: {raw}")
        host = parsed.hostname.lower().rstrip(".")
        port = parsed.port
        normalized = f"{parsed.scheme}://{host}"
        if port:
            normalized = f"{normalized}:{port}"
        return Target(
            raw=raw,
            normalized=normalized,
            kind=classify_host(host),
            host=host,
            scheme=parsed.scheme,
            port=port,
        )

    host = parsed.hostname or raw
    host = host.lower().rstrip(".")
    port = parsed.port
    normalized = host if port is None else f"{host}:{port}"
    return Target(raw=raw, normalized=normalized, kind=classify_host(host), host=host, port=port)


def is_url_allowed(url: str, scope: Scope) -> bool:
    return classify_discovered_url(url, scope) == AssetScopeStatus.IN_SCOPE


def classify_discovered_url(url: str, scope: Scope) -> AssetScopeStatus:
    parsed = urlparse(url)
    if parsed.scheme.lower() not in scope.allowed_schemes:
        return AssetScopeStatus.OUT_OF_SCOPE
    if not parsed.hostname:
        return AssetScopeStatus.OUT_OF_SCOPE

    host = parsed.hostname.lower().rstrip(".")
    port = parsed.port or default_port_for_scheme(parsed.scheme)
    if scope.allowed_ports and port not in scope.allowed_ports:
        return AssetScopeStatus.OUT_OF_SCOPE

    if is_ip_address(host):
        if host in scope.allowed_ips:
            return AssetScopeStatus.IN_SCOPE
        return candidate_or_out(scope)
    if any(host == domain or host.endswith(f".{domain}") for domain in scope.allowed_domains):
        return AssetScopeStatus.IN_SCOPE
    return candidate_or_out(scope)


def candidate_or_out(scope: Scope) -> AssetScopeStatus:
    if scope.mode == "broad" and scope.candidate_assets_enabled:
        return AssetScopeStatus.CANDIDATE
    return AssetScopeStatus.OUT_OF_SCOPE


def classify_host(host: str) -> str:
    if is_ip_address(host):
        return "ip"
    if "." in host:
        return "domain"
    return "hostname"


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def default_port_for_scheme(scheme: str) -> int | None:
    if scheme == "http":
        return 80
    if scheme == "https":
        return 443
    return None


def unique_tuple(values: list[Any]) -> tuple[Any, ...]:
    seen = set()
    unique = []
    for value in values:
        if value is None or value in seen:
            continue
        seen.add(value)
        unique.append(value)
    return tuple(unique)
