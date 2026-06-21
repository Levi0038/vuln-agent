from __future__ import annotations

FINDING_STATES = ("false_positive", "informational", "probable", "confirmed")
STATE_RANK = {
    "false_positive": 0,
    "informational": 1,
    "probable": 2,
    "confirmed": 3,
}
SEVERITY_RANK = {
    "informational": 0,
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def normalize_finding_state(value: object, default: str = "informational") -> str:
    state = str(value or "").strip().lower()
    return state if state in FINDING_STATES else default


def confidence_from_status(status: object) -> str:
    return normalize_finding_state(status)


def merge_confidence(left: object, right: object) -> str:
    return stronger_state(left, right)


def stronger_state(left: object, right: object) -> str:
    left_state = normalize_finding_state(left)
    right_state = normalize_finding_state(right)
    return right_state if STATE_RANK[right_state] > STATE_RANK[left_state] else left_state


def merge_severity(left: object, right: object) -> str:
    left_severity = normalize_severity(left)
    right_severity = normalize_severity(right)
    return right_severity if SEVERITY_RANK[right_severity] > SEVERITY_RANK[left_severity] else left_severity


def normalize_severity(value: object, default: str = "info") -> str:
    severity = str(value or "").strip().lower()
    return severity if severity in SEVERITY_RANK else default
