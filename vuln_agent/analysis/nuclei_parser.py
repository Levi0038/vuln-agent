from __future__ import annotations

import json
from typing import Any


def parse_nuclei_jsonl(output: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    skipped_lines = 0
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            skipped_lines += 1
            continue
        finding = nuclei_item_to_finding(item)
        if finding:
            findings.append(finding)
            observations.append(
                {
                    "type": "nuclei_result",
                    "value": item,
                    "confidence": 0.9,
                }
            )
    if skipped_lines:
        observations.append(
            {
                "type": "nuclei_parse_warning",
                "value": {"skipped_lines": skipped_lines},
                "confidence": 1.0,
            }
        )
    return {"findings": findings, "observations": observations}


def nuclei_item_to_finding(item: dict[str, Any]) -> dict[str, Any] | None:
    info = item.get("info") if isinstance(item.get("info"), dict) else {}
    template_id = str(item.get("template-id") or item.get("template_id") or "")
    name = str(info.get("name") or template_id or "Nuclei finding")
    matched_at = str(item.get("matched-at") or item.get("matched") or item.get("host") or "")
    if not matched_at:
        return None
    severity = str(info.get("severity") or item.get("severity") or "info").lower()
    evidence = {
        "template_id": template_id,
        "template": item.get("template"),
        "matcher_name": item.get("matcher-name"),
        "type": item.get("type"),
        "host": item.get("host"),
        "matched_at": matched_at,
        "extracted_results": item.get("extracted-results") or item.get("extracted_results"),
        "curl_command": item.get("curl-command"),
        "info": info,
    }
    return {
        "title": name,
        "severity": normalize_severity(severity),
        "confidence": "probable",
        "status": "probable",
        "url": matched_at,
        "evidence": evidence,
    }


def normalize_severity(value: str) -> str:
    if value in {"info", "low", "medium", "high", "critical"}:
        return value
    return "info"
