from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from vuln_agent.analysis.fingerprint import build_fingerprint
from vuln_agent.analysis.nuclei_template_index import NucleiTemplate, load_template_index
from vuln_agent.memory import MemoryStore


DEFAULT_SELECTION = {
    "enabled": True,
    "mapping_path": "rules/template_mapping.yaml",
    "templates_root": "",
    "max_templates": 80,
    "max_tags": 20,
    "min_score": 20,
    "fallback_tags": ["exposure", "misconfig", "cve"],
    "excluded_tags": ["dos", "fuzz", "intrusive", "bruteforce"],
}


@dataclass(frozen=True)
class NucleiSelectionPlan:
    templates: list[str]
    tags: list[str]
    exclude_tags: list[str]
    fingerprint: dict[str, Any]
    reasons: list[dict[str, Any]]
    mode: str

    def to_observation(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "templates": self.templates,
            "tags": self.tags,
            "exclude_tags": self.exclude_tags,
            "fingerprint": self.fingerprint,
            "reasons": self.reasons,
        }


def select_nuclei_templates(
    store: MemoryStore,
    run_id: str,
    nuclei_config: dict[str, Any],
    project_root: Path,
) -> NucleiSelectionPlan:
    selection_config = merge_selection_config(nuclei_config.get("template_selection"))
    fingerprint = build_fingerprint(store, run_id)
    configured_templates = normalize_string_list(nuclei_config.get("templates"))
    configured_tags = normalize_list(nuclei_config.get("tags"))
    excluded_tags = normalize_list(selection_config.get("excluded_tags"))
    fallback_tags = normalize_list(selection_config.get("fallback_tags")) or configured_tags

    if not bool(selection_config.get("enabled", True)):
        return NucleiSelectionPlan(
            templates=configured_templates,
            tags=configured_tags,
            exclude_tags=excluded_tags,
            fingerprint=fingerprint,
            reasons=[{"type": "configured", "reason": "automatic template selection disabled"}],
            mode="configured",
        )

    mapping = load_mapping(project_root, str(selection_config.get("mapping_path", "")))
    tag_scores, path_scores, reasons = score_from_fingerprint(fingerprint, mapping)
    for tag in configured_tags:
        tag_scores[tag] = max(tag_scores.get(tag, 0), 10)
        reasons.append({"type": "configured_tag", "tag": tag, "score": 10})

    selected_tags = select_tags(
        tag_scores,
        fallback_tags=fallback_tags,
        excluded_tags=excluded_tags,
        max_tags=int(selection_config.get("max_tags", 20)),
    )
    templates_root = resolve_templates_root(project_root, str(selection_config.get("templates_root", "")))
    template_index = load_template_index(templates_root)
    selected_templates = select_template_paths(
        template_index=template_index,
        templates_root=templates_root,
        tag_scores=tag_scores,
        path_scores=path_scores,
        allowed_severity=normalize_list(nuclei_config.get("severity")),
        excluded_tags=excluded_tags,
        min_score=int(selection_config.get("min_score", 20)),
        max_templates=int(selection_config.get("max_templates", 80)),
    )

    templates = merge_unique(configured_templates, selected_templates)
    mode = "auto_templates" if selected_templates else "auto_tags"
    # 使用具体模板路径时不再同时传 -tags，避免 nuclei 对已挑出的模板再次过滤。
    execution_tags = [] if selected_templates else selected_tags
    return NucleiSelectionPlan(
        templates=templates,
        tags=execution_tags,
        exclude_tags=excluded_tags,
        fingerprint=fingerprint,
        reasons=reasons[:200],
        mode=mode,
    )


def merge_selection_config(raw_config: Any) -> dict[str, Any]:
    config = dict(DEFAULT_SELECTION)
    if isinstance(raw_config, dict):
        config.update(raw_config)
    return config


def load_mapping(project_root: Path, mapping_path: str) -> dict[str, Any]:
    if not mapping_path:
        return {}
    path = Path(mapping_path)
    if not path.is_absolute():
        path = project_root / path
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle) or {}
    return loaded if isinstance(loaded, dict) else {}


def score_from_fingerprint(
    fingerprint: dict[str, Any],
    mapping: dict[str, Any],
) -> tuple[dict[str, int], dict[str, int], list[dict[str, Any]]]:
    tag_scores: dict[str, int] = {}
    path_scores: dict[str, int] = {}
    reasons: list[dict[str, Any]] = []
    technologies = set(normalize_list(fingerprint.get("technologies")))
    categories = set(normalize_list(fingerprint.get("categories")))
    endpoint_labels = fingerprint.get("endpoint_labels", {})
    interesting_paths = normalize_list(fingerprint.get("interesting_paths"))

    entries = mapping.get("technologies", {})
    if isinstance(entries, dict):
        for name, raw_entry in entries.items():
            if not isinstance(raw_entry, dict):
                continue
            aliases = {str(name).lower(), *normalize_list(raw_entry.get("aliases"))}
            entry_categories = set(normalize_list(raw_entry.get("categories")))
            matched_by = []
            if technologies & aliases:
                matched_by.append("technology")
            if categories & entry_categories:
                matched_by.append("category")
            if any(path_matches(path, raw_entry) for path in interesting_paths):
                matched_by.append("path")
            if not matched_by:
                continue
            score = 50 if "technology" in matched_by else 30
            if "path" in matched_by:
                score += 20
            add_scores(tag_scores, normalize_list(raw_entry.get("tags")), score)
            add_scores(path_scores, normalize_list(raw_entry.get("template_paths")), score)
            reasons.append(
                {
                    "type": "mapping",
                    "name": str(name),
                    "matched_by": matched_by,
                    "tags": normalize_list(raw_entry.get("tags")),
                    "template_paths": normalize_list(raw_entry.get("template_paths")),
                    "score": score,
                }
            )

    label_entries = mapping.get("endpoint_labels", {})
    if isinstance(label_entries, dict) and isinstance(endpoint_labels, dict):
        for label, count in endpoint_labels.items():
            raw_entry = label_entries.get(label)
            if not isinstance(raw_entry, dict):
                continue
            score = 20 + min(int(count), 5) * 5
            add_scores(tag_scores, normalize_list(raw_entry.get("tags")), score)
            add_scores(path_scores, normalize_list(raw_entry.get("template_paths")), score)
            reasons.append(
                {
                    "type": "endpoint_label",
                    "label": label,
                    "count": int(count),
                    "tags": normalize_list(raw_entry.get("tags")),
                    "template_paths": normalize_list(raw_entry.get("template_paths")),
                    "score": score,
                }
            )

    if interesting_paths:
        add_scores(tag_scores, ["exposure", "misconfig"], 15)
        reasons.append(
            {
                "type": "interesting_paths",
                "count": len(interesting_paths),
                "tags": ["exposure", "misconfig"],
                "score": 15,
            }
        )
    return tag_scores, path_scores, reasons


def select_tags(
    tag_scores: dict[str, int],
    fallback_tags: list[str],
    excluded_tags: list[str],
    max_tags: int,
) -> list[str]:
    excluded = set(excluded_tags)
    ranked = [
        tag
        for tag, _score in sorted(tag_scores.items(), key=lambda item: (-item[1], item[0]))
        if tag and tag not in excluded
    ]
    if not ranked:
        ranked = [tag for tag in fallback_tags if tag not in excluded]
    return ranked[:max_tags]


def select_template_paths(
    template_index: list[NucleiTemplate],
    templates_root: Path | None,
    tag_scores: dict[str, int],
    path_scores: dict[str, int],
    allowed_severity: list[str],
    excluded_tags: list[str],
    min_score: int,
    max_templates: int,
) -> list[str]:
    if not template_index or templates_root is None:
        return []
    allowed = set(allowed_severity)
    excluded = set(excluded_tags)
    ranked: list[tuple[int, str]] = []
    for template in template_index:
        if allowed and template.severity not in allowed:
            continue
        if set(template.tags) & excluded:
            continue
        score = sum(tag_scores.get(tag, 0) for tag in template.tags)
        normalized_path = template.path.replace("\\", "/")
        for path_prefix, path_score in path_scores.items():
            if normalized_path.startswith(path_prefix.replace("\\", "/").strip("/")):
                score += path_score
        if score >= min_score:
            ranked.append((score, str(templates_root / template.path)))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    return [path for _score, path in ranked[:max_templates]]


def add_scores(scores: dict[str, int], keys: list[str], score: int) -> None:
    for key in keys:
        if not key:
            continue
        scores[key] = scores.get(key, 0) + score


def path_matches(path: str, entry: dict[str, Any]) -> bool:
    lowered = path.lower()
    for token in normalize_list(entry.get("path_keywords")):
        if token and token in lowered:
            return True
    return False


def resolve_templates_root(project_root: Path, raw_value: str) -> Path | None:
    if not raw_value:
        return None
    path = Path(raw_value)
    if not path.is_absolute():
        path = project_root / path
    return path


def normalize_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip().lower() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip().lower() for item in value if str(item).strip()]
    return []


def normalize_string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    return []


def merge_unique(left: list[str], right: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for item in [*left, *right]:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result
