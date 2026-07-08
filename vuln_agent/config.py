from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv


DEFAULT_CONFIG: dict[str, Any] = {
    "app": {
        "runs_dir": "runs",
        "log_level": "info",
    },
    "scan": {
        "default_mode": "initialize",
        "save_config_snapshot": True,
    },
    "safety": {
        "require_authorization_ack": True,
        "discovery_mode": "broad",
        "candidate_assets_enabled": True,
        "active_testing_requires_in_scope": True,
        "allow_passive": True,
        "allow_active": False,
        "allow_intrusive": False,
        "default_schemes": ["https", "http"],
        "default_ports": [],
        "max_depth": None,
        "max_requests_per_second": 2,
    },
    "llm": {
        "provider": "openai",
        "model": "gpt-5.5",
        "api_key": "",
        "base_url": "https://api.openai.com/v1",
        "timeout_seconds": 60,
        "max_retries": 2,
        "temperature": 0.1,
    },
    "nuclei": {
        "templates": [],
        "tags": ["exposure", "misconfig", "cve"],
        "severity": ["low", "medium", "high", "critical"],
        "rate_limit": 2,
        "max_targets": 100,
        "template_selection": {
            "enabled": True,
            "mapping_path": "vuln_agent/data/nuclei_template_mapping.yaml",
            "templates_root": "",
            "max_templates": 80,
            "max_tags": 20,
            "min_score": 20,
            "fallback_tags": ["exposure", "misconfig", "cve"],
            "excluded_tags": ["dos", "fuzz", "intrusive", "bruteforce"],
        },
    },
    "auth": {
        "profiles": {},
        "login_script_timeout_seconds": 30,
        "max_replay_endpoints": 100,
        "allow_unsafe_methods": False,
        "parameter_mutation": {
            "enabled": True,
            "max_mutations_per_endpoint": 3,
        },
    },
    "asset_discovery": {
        "sources": [
            "crtsh",
            "oneforall",
            "ksubdomain",
            "hunter",
            "fofa",
            "quake",
            "zerozone",
            "daydaymap",
            "threatbook",
            "zoomeye",
            "shodan",
        ],
        "max_results": 200,
        "oneforall_path": "D:/ctf/tools/信息收集/OneForAll-0.4.5（子域名）/oneforall.py",
        "ksubdomain_path": "D:/ctf/tools/信息收集/KSubdomain-v2.4.0-windows-amd64/ksubdomain.exe",
        "ksubdomain": {
            "enabled": True,
            "mode": "verify",
            "resolvers": "",
            "timeout_seconds": 60,
            "max_verify": 1000,
        },
        "platforms": {},
    },
    "port_scan": {
        "masscan_path": "D:/ctf/tools/信息收集/masscan-master/bin/masscan.exe",
        "nmap_path": "",
        "default_ports": "web",
        "masscan_rate": 1000,
        "timeout_seconds": 180,
    },
}

SENSITIVE_CONFIG_KEYS = {
    "api_key",
    "authorization",
    "cookie",
    "cookies",
    "header",
    "headers",
    "password",
    "secret",
    "session",
    "token",
}
ENV_PLACEHOLDER_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


@dataclass(frozen=True)
class AppConfig:
    """Resolved application configuration for the current CLI invocation."""

    data: dict[str, Any]
    source: Path | None
    project_root: Path

    @property
    def runs_dir(self) -> Path:
        raw_value = self.data.get("app", {}).get("runs_dir", DEFAULT_CONFIG["app"]["runs_dir"])
        path = Path(str(raw_value))
        if path.is_absolute():
            return path
        return self.project_root / path

    @property
    def save_config_snapshot(self) -> bool:
        return bool(
            self.data.get("scan", {}).get(
                "save_config_snapshot",
                DEFAULT_CONFIG["scan"]["save_config_snapshot"],
            )
        )

    @property
    def require_authorization_ack(self) -> bool:
        return bool(
            self.data.get("safety", {}).get(
                "require_authorization_ack",
                DEFAULT_CONFIG["safety"]["require_authorization_ack"],
            )
        )

    @property
    def safety(self) -> dict[str, Any]:
        return dict(self.data.get("safety", DEFAULT_CONFIG["safety"]))

    @property
    def llm(self) -> dict[str, Any]:
        return dict(self.data.get("llm", DEFAULT_CONFIG["llm"]))

    @property
    def nuclei(self) -> dict[str, Any]:
        return dict(self.data.get("nuclei", DEFAULT_CONFIG["nuclei"]))

    @property
    def auth(self) -> dict[str, Any]:
        return dict(self.data.get("auth", DEFAULT_CONFIG["auth"]))

    @property
    def asset_discovery(self) -> dict[str, Any]:
        return dict(self.data.get("asset_discovery", DEFAULT_CONFIG["asset_discovery"]))

    def sanitized_data(self) -> dict[str, Any]:
        return sanitize_config(self.data)


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def resolve_env_placeholders(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: resolve_env_placeholders(item) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve_env_placeholders(item) for item in value]
    if not isinstance(value, str):
        return value

    matches = ENV_PLACEHOLDER_PATTERN.findall(value)
    if not matches:
        return value

    resolved = value
    for env_name in matches:
        env_value = os.getenv(env_name)
        if env_value is None:
            raise ValueError(f"Missing environment variable required by config: {env_name}")
        resolved = resolved.replace(f"${{{env_name}}}", env_value)
    return resolved


def sanitize_config(value: Any) -> Any:
    if isinstance(value, dict):
        sanitized = {}
        for key, item in value.items():
            if is_sensitive_config_key(str(key)):
                sanitized[key] = "<redacted>"
            else:
                sanitized[key] = sanitize_config(item)
        return sanitized
    if isinstance(value, list):
        return [sanitize_config(item) for item in value]
    return value


def is_sensitive_config_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in SENSITIVE_CONFIG_KEYS:
        return True
    return lowered.endswith(("_api_key", "_token", "_secret", "_password"))


def load_config(path: Path | None = None, project_root: Path | None = None) -> AppConfig:
    resolved_root = project_root or Path.cwd()
    config_path = path or resolved_root / "config.yaml"
    dotenv_path = resolved_root / ".env"
    if dotenv_path.exists():
        load_dotenv(dotenv_path=dotenv_path, override=False)

    config_data = DEFAULT_CONFIG
    source: Path | None = None
    if config_path.exists():
        with config_path.open("r", encoding="utf-8") as handle:
            loaded = yaml.safe_load(handle) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"Config file must contain a mapping: {config_path}")
        config_data = deep_merge(DEFAULT_CONFIG, loaded)
        source = config_path

    config_data = resolve_env_placeholders(config_data)
    return AppConfig(data=config_data, source=source, project_root=resolved_root)
