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
ASSET_DISCOVERY_KEYWORDS = (
    "相关资产",
    "关联资产",
    "其他资产",
    "资产信息",
    "子域名",
    "旁站",
    "c段",
    "ip段",
    "测绘",
    "oneforall",
    "oneforal",
    "fofa",
    "hunter",
    "quake",
    "zoomeye",
    "shodan",
    "daydaymap",
    "微步",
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
AUTHORIZATION_TEST_KEYWORDS = (
    "未授权访问",
    "未授权检测",
    "unauthorized",
    "auth bypass",
    "权限绕过",
)
MASS_ASSIGNMENT_KEYWORDS = (
    "mass assignment",
    "批量赋值",
    "批量分配",
    "越权赋值",
)
GRAPHQL_KEYWORDS = (
    "graphql",
    "introspection",
    "内省",
    "__schema",
)
IDOR_KEYWORDS = (
    "idor",
    "越权",
    "水平越权",
    "垂直越权",
    "权限",
    "业务逻辑",
)
BRUTE_FORCE_KEYWORDS = (
    "弱口令",
    "爆破",
    "bruteforce",
    "brute force",
    "password spraying",
    "默认密码",
    "口令喷洒",
)
BUILTIN_WORDLIST_KEYWORDS = (
    "使用内置弱口令",
    "内置弱口令",
    "内置字典",
    "默认字典",
    "常见用户名",
    "常见密码",
    "默认用户名",
    "你内置的字典",
)
LOGIN_DISCOVERY_KEYWORDS = (
    "允许扫描登录入口",
    "允许你扫描登录入口",
    "允许查找登录入口",
    "帮我找登录入口",
    "自动发现登录入口",
)
RATE_CONFIRM_KEYWORDS = (
    "低速",
    "限速",
    "速率",
    "每秒",
    "每分钟",
    "避免锁定",
    "不锁定账号",
    "rate",
    "rps",
)
CANDIDATE_SCOPE_CONFIRM_KEYWORDS = (
    "加入并依次测试",
    "加入并测试",
    "加入作用域",
    "加入范围",
    "纳入主动扫描",
    "纳入扫描范围",
    "这些资产有授权",
    "这些也有授权",
    "确认授权这些",
    "依次测试",
)
SUBDOMAIN_TEST_KEYWORDS = (
    "依次测试",
    "测试子域名",
    "子域名中的漏洞",
    "子域名漏洞",
    "逐个测试",
    "逐一测试",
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
    requested_focus: tuple[str, ...] = ()
    brute_force_requested: bool = False
    brute_force_authorized: bool = False
    brute_force_has_credentials: bool = False
    brute_force_allows_builtin_wordlist: bool = False
    brute_force_allows_login_discovery: bool = False
    brute_force_rate_confirmed: bool = False
    wants_asset_discovery: bool = False
    candidate_scope_confirmed: bool = False
    subdomain_testing_requested: bool = False

    def to_state(self) -> dict[str, Any]:
        return {
            "wants_vulnerability_hunt": self.wants_vulnerability_hunt,
            "wants_lightweight_scan": self.wants_lightweight_scan,
            "authorization_ack": self.authorization_ack,
            "has_spa_fragment": self.has_spa_fragment,
            "original_target": self.original_target,
            "normalized_target": self.normalized_target,
            "spa_url": self.spa_url,
            "requested_focus": list(self.requested_focus),
            "brute_force_requested": self.brute_force_requested,
            "brute_force_authorized": self.brute_force_authorized,
            "brute_force_has_credentials": self.brute_force_has_credentials,
            "brute_force_allows_builtin_wordlist": self.brute_force_allows_builtin_wordlist,
            "brute_force_allows_login_discovery": self.brute_force_allows_login_discovery,
            "brute_force_rate_confirmed": self.brute_force_rate_confirmed,
            "wants_asset_discovery": self.wants_asset_discovery,
            "candidate_scope_confirmed": self.candidate_scope_confirmed,
            "subdomain_testing_requested": self.subdomain_testing_requested,
        }


def infer_user_intent_hints(user_message: str) -> UserIntentHints:
    lowered = user_message.lower()
    target = extract_first_target(user_message)
    spa_url = target if target and urlparse(target).fragment else None
    requested_focus = detect_requested_focus(lowered)
    brute_force_requested = detect_brute_force_requested(lowered)
    authorization_ack = detect_authorization_ack(lowered)
    return UserIntentHints(
        wants_vulnerability_hunt=any(keyword in lowered for keyword in VULN_HUNT_KEYWORDS),
        wants_lightweight_scan=any(keyword in lowered for keyword in LIGHTWEIGHT_KEYWORDS),
        authorization_ack=authorization_ack,
        has_spa_fragment=bool(spa_url),
        original_target=target,
        normalized_target=strip_url_fragment(target) if target else None,
        spa_url=spa_url,
        requested_focus=tuple(requested_focus),
        brute_force_requested=brute_force_requested,
        brute_force_authorized=brute_force_requested and authorization_ack,
        brute_force_has_credentials=detect_brute_force_credentials(lowered),
        brute_force_allows_builtin_wordlist=any(keyword in lowered for keyword in BUILTIN_WORDLIST_KEYWORDS),
        brute_force_allows_login_discovery=any(keyword in lowered for keyword in LOGIN_DISCOVERY_KEYWORDS),
        brute_force_rate_confirmed=any(keyword in lowered for keyword in RATE_CONFIRM_KEYWORDS),
        wants_asset_discovery=detect_asset_discovery_requested(lowered),
        candidate_scope_confirmed=detect_candidate_scope_confirmed(lowered),
        subdomain_testing_requested=detect_subdomain_testing_requested(lowered),
    )


def detect_authorization_ack(lowered_message: str) -> bool:
    if any(negation in lowered_message for negation in AUTHORIZATION_NEGATIONS):
        return False
    if any(keyword in lowered_message for keyword in AUTHORIZATION_KEYWORDS):
        return True
    return "授权" in lowered_message and any(token in lowered_message for token in ("有", "已有", "确认", "获得", "允许"))


def detect_requested_focus(lowered_message: str) -> list[str]:
    focus = []
    if detect_asset_discovery_requested(lowered_message):
        focus.append("asset_discovery")
    if detect_brute_force_requested(lowered_message):
        focus.append("brute_force")
    if any(keyword in lowered_message for keyword in AUTHORIZATION_TEST_KEYWORDS):
        focus.append("authorization_logic")
    if any(keyword in lowered_message for keyword in MASS_ASSIGNMENT_KEYWORDS):
        focus.append("mass_assignment")
    if any(keyword in lowered_message for keyword in GRAPHQL_KEYWORDS):
        focus.append("graphql")
    if any(keyword in lowered_message for keyword in IDOR_KEYWORDS):
        focus.append("idor")
    if "xss" in lowered_message or "跨站" in lowered_message:
        focus.append("xss")
    if "sqli" in lowered_message or "sql注入" in lowered_message or "sql 注入" in lowered_message:
        focus.append("sqli")
    if "ssrf" in lowered_message:
        focus.append("ssrf")
    if "ssti" in lowered_message or "模板注入" in lowered_message:
        focus.append("ssti")
    return dedupe(focus)


def detect_brute_force_requested(lowered_message: str) -> bool:
    return any(keyword in lowered_message for keyword in BRUTE_FORCE_KEYWORDS)


def detect_asset_discovery_requested(lowered_message: str) -> bool:
    return any(keyword in lowered_message for keyword in ASSET_DISCOVERY_KEYWORDS)


def detect_candidate_scope_confirmed(lowered_message: str) -> bool:
    return any(keyword in lowered_message for keyword in CANDIDATE_SCOPE_CONFIRM_KEYWORDS)


def detect_subdomain_testing_requested(lowered_message: str) -> bool:
    return any(keyword in lowered_message for keyword in SUBDOMAIN_TEST_KEYWORDS)


def detect_brute_force_credentials(lowered_message: str) -> bool:
    text_without_urls = URL_PATTERN.sub(" ", lowered_message)
    if any(keyword in lowered_message for keyword in BUILTIN_WORDLIST_KEYWORDS):
        return False
    has_username_hint = any(token in text_without_urls for token in ("用户名", "账号", "账户", "usernames", "username", "users"))
    has_password_hint = any(token in text_without_urls for token in ("密码", "口令", "passwords", "password", "passlist"))
    has_file_hint = any(token in text_without_urls for token in (".txt", ".csv", "字典", "列表", "wordlist"))
    has_inline_pair = bool(re.search(r"\b[\w.-]{2,32}\s*[:/]\s*[\w@#$%^&*().!+-]{2,64}\b", text_without_urls))
    return (has_username_hint and has_password_hint) or (has_file_hint and has_password_hint) or has_inline_pair


def dedupe(values: list[str]) -> list[str]:
    seen = set()
    result = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def apply_intent_overrides(action_parameters: dict[str, Any], hints: UserIntentHints) -> dict[str, Any]:
    parameters = dict(action_parameters)
    if hints.wants_vulnerability_hunt and not hints.wants_lightweight_scan:
        parameters["intent_strategy"] = "evidence_driven_vulnerability_hunt"
        parameters["preferred_depth"] = "deep"
        parameters.setdefault("planning_style", "llm_led_feature_hypothesis")
    if hints.requested_focus:
        parameters["requested_focus"] = list(hints.requested_focus)
        if "asset_discovery" in hints.requested_focus:
            parameters["intent_strategy"] = "asset_expansion_first"
            parameters["preferred_depth"] = "asset_discovery"
            parameters.setdefault("planning_style", "llm_led_asset_reasoning")
        if "brute_force" in hints.requested_focus:
            parameters["intent_strategy"] = "credential_attack_requires_user_parameters"
            parameters["preferred_depth"] = "ask_before_active_testing"
            parameters["brute_force_requested"] = True
            parameters["brute_force_authorized"] = hints.brute_force_authorized
            parameters["brute_force_has_credentials"] = hints.brute_force_has_credentials
            parameters["brute_force_allows_builtin_wordlist"] = hints.brute_force_allows_builtin_wordlist
            parameters["brute_force_allows_login_discovery"] = hints.brute_force_allows_login_discovery
            parameters["brute_force_rate_confirmed"] = hints.brute_force_rate_confirmed
        if any(item in hints.requested_focus for item in ("authorization_logic", "mass_assignment", "idor", "graphql")):
            parameters["intent_strategy"] = "targeted_followup_research"
            parameters["preferred_depth"] = "deep"
            parameters.setdefault("planning_style", "llm_led_targeted_followup")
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
