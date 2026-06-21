from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any
from urllib.parse import urlparse, urlunparse


VULN_HUNT_KEYWORDS = (
    "漏洞",
    "挖洞",
    "漏洞挖掘",
    "找洞",
    "安全测试",
    "渗透",
    "扫描漏洞",
    "find vulnerabilities",
    "vulnerability",
    "pentest",
)

LIGHTWEIGHT_KEYWORDS = (
    "轻量",
    "被动",
    "只做信息收集",
    "不要外部工具",
    "不要nuclei",
    "不跑nuclei",
    "passive",
    "lightweight",
)
URL_PATTERN = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
AUTHORIZATION_KEYWORDS = (
    "已有授权",
    "有授权",
    "授权测试",
    "授权扫描",
    "已授权",
    "我的资产",
    "自己的资产",
    "允许测试",
    "同意测试",
    "permission",
    "authorized",
    "authorised",
)
AUTHORIZATION_NEGATIONS = (
    "没有授权",
    "无授权",
    "未授权",
    "没授权",
    "未获得授权",
    "no permission",
    "not authorized",
    "not authorised",
)


@dataclass(frozen=True)
class UserIntentHints:
    wants_vulnerability_hunt: bool = False
    wants_lightweight_scan: bool = False
    authorization_ack: bool = False
    has_spa_fragment: bool = False
    original_target: str | None = None
    normalized_target: str | None = None
    spa_url: str | None = None

    def to_state(self) -> dict[str, Any]:
        return {
            "wants_vulnerability_hunt": self.wants_vulnerability_hunt,
            "wants_lightweight_scan": self.wants_lightweight_scan,
            "authorization_ack": self.authorization_ack,
            "has_spa_fragment": self.has_spa_fragment,
            "original_target": self.original_target,
            "normalized_target": self.normalized_target,
            "spa_url": self.spa_url,
        }


def infer_user_intent_hints(user_message: str) -> UserIntentHints:
    lowered = user_message.lower()
    target = extract_first_target(user_message)
    spa_url = target if target and urlparse(target).fragment else None
    return UserIntentHints(
        wants_vulnerability_hunt=any(keyword in lowered for keyword in VULN_HUNT_KEYWORDS),
        wants_lightweight_scan=any(keyword in lowered for keyword in LIGHTWEIGHT_KEYWORDS),
        authorization_ack=detect_authorization_ack(lowered),
        has_spa_fragment=bool(spa_url),
        original_target=target,
        normalized_target=strip_url_fragment(target) if target else None,
        spa_url=spa_url,
    )


def detect_authorization_ack(lowered_message: str) -> bool:
    if any(negation in lowered_message for negation in AUTHORIZATION_NEGATIONS):
        return False
    if any(keyword in lowered_message for keyword in AUTHORIZATION_KEYWORDS):
        return True
    return "授权" in lowered_message and any(token in lowered_message for token in ("有", "已有", "确认", "获得", "允许"))


def apply_intent_overrides(action_parameters: dict[str, Any], hints: UserIntentHints) -> dict[str, Any]:
    parameters = dict(action_parameters)
    if hints.wants_vulnerability_hunt and not hints.wants_lightweight_scan:
        parameters["intent_strategy"] = "evidence_driven_vulnerability_hunt"
        parameters["preferred_depth"] = "deep"
        parameters.setdefault(
            "suggested_tool_sequence",
            [
                "web_probe",
                "site_crawl",
                "playwright_crawl",
                "swagger_probe",
                "advanced_vuln_scan",
                "business_logic",
                "nuclei",
            ],
        )
    if hints.has_spa_fragment:
        parameters["spa_url"] = hints.spa_url
        parameters["prefer_browser_crawl"] = True
        if parameters.get("target") == hints.original_target and hints.normalized_target:
            parameters["target"] = hints.normalized_target
    parameters["allow_unsafe_methods"] = False
    return parameters


def extract_first_target(text: str) -> str | None:
    match = URL_PATTERN.search(text)
    if not match:
        return None
    return match.group(0).strip().strip("。；;\"'")


def strip_url_fragment(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url)
    if not parsed.fragment:
        return url
    return urlunparse(parsed._replace(fragment=""))
