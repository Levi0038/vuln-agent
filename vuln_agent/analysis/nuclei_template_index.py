from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class NucleiTemplate:
    template_id: str
    path: str
    tags: tuple[str, ...]
    severity: str
    name: str


def load_template_index(templates_root: Path | None) -> list[NucleiTemplate]:
    if templates_root is None or not templates_root.exists() or not templates_root.is_dir():
        return []

    templates: list[NucleiTemplate] = []
    for path in templates_root.rglob("*"):
        if path.suffix.lower() not in {".yaml", ".yml"}:
            continue
        template = parse_template(path, templates_root)
        if template is not None:
            templates.append(template)
    return templates


def parse_template(path: Path, templates_root: Path) -> NucleiTemplate | None:
    try:
        with path.open("r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
    except (OSError, yaml.YAMLError, UnicodeDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    info = raw.get("info")
    if not isinstance(info, dict):
        info = {}

    raw_tags = info.get("tags", [])
    if isinstance(raw_tags, str):
        tags = tuple(normalize_token(item) for item in raw_tags.split(",") if normalize_token(item))
    elif isinstance(raw_tags, list):
        tags = tuple(normalize_token(item) for item in raw_tags if normalize_token(item))
    else:
        tags = ()

    template_id = str(raw.get("id") or path.stem)
    severity = normalize_token(info.get("severity") or "info")
    name = str(info.get("name") or template_id)
    return NucleiTemplate(
        template_id=template_id,
        path=str(path.relative_to(templates_root)),
        tags=tags,
        severity=severity or "info",
        name=name,
    )


def normalize_token(value: Any) -> str:
    return str(value).strip().lower()
