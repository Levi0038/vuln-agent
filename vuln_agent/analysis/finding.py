from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from vuln_agent.analysis.confidence import confidence_from_status, normalize_finding_state
from vuln_agent.analysis.dedup import build_dedup_key, evidence_hash


@dataclass(frozen=True)
class NormalizedFinding:
    title: str
    severity: str
    confidence: str
    status: str
    url: str | None
    evidence: dict[str, Any]
    dedup_key: str
    evidence_hash: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "status": self.status,
            "url": self.url,
            "evidence": self.evidence,
            "dedup_key": self.dedup_key,
            "evidence_hash": self.evidence_hash,
        }


def normalize_finding(raw: dict[str, Any]) -> NormalizedFinding:
    evidence = raw.get("evidence") if isinstance(raw.get("evidence"), dict) else {}
    status = normalize_finding_state(raw.get("status") or raw.get("confidence"))
    confidence = normalize_finding_state(raw.get("confidence") or status)
    finding = {
        "title": str(raw.get("title") or "Untitled finding"),
        "severity": str(raw.get("severity") or "info").lower(),
        "confidence": confidence,
        "status": status,
        "url": raw.get("url"),
        "evidence": evidence,
    }
    return NormalizedFinding(
        title=finding["title"],
        severity=finding["severity"],
        confidence=finding["confidence"],
        status=finding["status"],
        url=str(finding["url"]) if finding["url"] else None,
        evidence=evidence,
        dedup_key=build_dedup_key(finding),
        evidence_hash=evidence_hash(evidence),
    )


def apply_verification(
    finding: NormalizedFinding,
    verification_status: str | None,
    verification_note: str | None,
) -> NormalizedFinding:
    if verification_status is None:
        return finding
    status = normalize_finding_state(verification_status, finding.status)
    evidence = merge_evidence(
        finding.evidence,
        {
            "verification": {
                "status": status,
                "note": verification_note or "",
            }
        },
    )
    return NormalizedFinding(
        title=finding.title,
        severity=finding.severity,
        confidence=confidence_from_status(status),
        status=status,
        url=finding.url,
        evidence=evidence,
        dedup_key=finding.dedup_key,
        evidence_hash=evidence_hash(evidence),
    )


def merge_evidence(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    merged = dict(left)
    for key, value in right.items():
        if key not in merged:
            merged[key] = value
            continue
        existing = merged[key]
        if isinstance(existing, dict) and isinstance(value, dict):
            merged[key] = merge_evidence(existing, value)
        elif isinstance(existing, list) and isinstance(value, list):
            merged[key] = merge_lists(existing, value)
        elif existing != value:
            merged[key] = value
    return merged


def merge_lists(left: list[Any], right: list[Any]) -> list[Any]:
    merged = list(left)
    for item in right:
        if item not in merged:
            merged.append(item)
    return merged
