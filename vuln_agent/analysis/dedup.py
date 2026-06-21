from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


def build_dedup_key(finding: dict[str, Any]) -> str:
    url = normalize_finding_url(str(finding.get("url") or ""))
    finding_type = infer_finding_type(finding)
    return stable_hash({"url": url, "type": finding_type})


def evidence_hash(evidence: dict[str, Any]) -> str:
    return stable_hash(evidence)


def infer_finding_type(finding: dict[str, Any]) -> str:
    evidence = finding.get("evidence")
    if not isinstance(evidence, dict):
        evidence = {}
    for key in ("rule_id", "template_id", "vulnerability_id", "finding_type"):
        value = evidence.get(key) or finding.get(key)
        if value:
            return normalize_token(str(value))
    return normalize_token(str(finding.get("title") or "unknown"))


def normalize_finding_url(url: str) -> str:
    if not url:
        return ""
    parsed = urlparse(url.strip())
    if not parsed.scheme or not parsed.netloc:
        return url.strip().rstrip("/")
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = parsed.path or "/"
    if path != "/":
        path = path.rstrip("/")
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
    return urlunparse((scheme, netloc, path, "", query, ""))


def stable_hash(value: Any) -> str:
    canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def normalize_token(value: str) -> str:
    lowered = value.strip().lower()
    lowered = re.sub(r"[^a-z0-9._:-]+", "-", lowered)
    return lowered.strip("-") or "unknown"
