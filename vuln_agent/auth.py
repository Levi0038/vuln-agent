from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AuthProfile:
    name: str
    headers: dict[str, str]
    role: str | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "headers": sorted(self.headers),
            "role": self.role,
        }


def load_auth_profiles(auth_config: dict[str, Any], project_root: Path) -> dict[str, AuthProfile]:
    raw_profiles = auth_config.get("profiles", {})
    if not isinstance(raw_profiles, dict):
        raise ValueError("auth.profiles must be a mapping.")
    timeout = int(auth_config.get("login_script_timeout_seconds", 30))
    profiles: dict[str, AuthProfile] = {}
    for name, raw_profile in raw_profiles.items():
        if not isinstance(raw_profile, dict):
            raise ValueError(f"auth.profiles.{name} must be a mapping.")
        profile_data = dict(raw_profile)
        script_path = profile_data.get("login_script")
        if script_path:
            profile_data = merge_profile_data(
                profile_data,
                run_login_script(Path(str(script_path)), project_root, timeout),
            )
        headers = normalize_headers(profile_data.get("headers", {}))
        cookies = normalize_cookies(profile_data.get("cookies", {}))
        if cookies and "Cookie" not in headers and "cookie" not in {key.lower() for key in headers}:
            headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in cookies.items())
        profiles[str(name)] = AuthProfile(
            name=str(name),
            headers=headers,
            role=str(profile_data.get("role")) if profile_data.get("role") is not None else None,
        )
    return profiles


def run_login_script(script_path: Path, project_root: Path, timeout_seconds: int) -> dict[str, Any]:
    resolved = script_path if script_path.is_absolute() else project_root / script_path
    if not resolved.is_file():
        raise ValueError(f"Login script not found: {resolved}")
    completed = subprocess.run(
        [sys.executable, str(resolved)],
        cwd=str(project_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout_seconds,
        check=False,
    )
    if completed.returncode != 0:
        raise ValueError(f"Login script failed: {completed.stderr.strip() or completed.returncode}")
    try:
        loaded = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Login script must print a JSON object: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ValueError("Login script must print a JSON object.")
    return loaded


def normalize_headers(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("auth profile headers must be a mapping.")
    return {str(key): str(item) for key, item in value.items()}


def normalize_cookies(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError("auth profile cookies must be a mapping.")
    return {str(key): str(item) for key, item in value.items()}


def merge_profile_data(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    merged = dict(left)
    for key, value in right.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            nested = dict(merged[key])
            nested.update(value)
            merged[key] = nested
        else:
            merged[key] = value
    return merged
