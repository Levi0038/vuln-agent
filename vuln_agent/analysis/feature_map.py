from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlparse


@dataclass
class FeatureDraft:
    key: str
    name: str
    category: str
    confidence: float
    evidence: list[str] = field(default_factory=list)
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    parameters: set[str] = field(default_factory=set)
    page_titles: list[str] = field(default_factory=list)
    ui_texts: list[str] = field(default_factory=list)
    form_fields: list[dict[str, Any]] = field(default_factory=list)
    js_contexts: list[dict[str, Any]] = field(default_factory=list)
    response_schema_fields: set[str] = field(default_factory=set)
    sensitive_fields: set[str] = field(default_factory=set)
    auth_required_guess: bool = False
    state_changing_guess: bool = False


FEATURE_RULES: tuple[tuple[str, str, tuple[str, ...], float], ...] = (
    ("auth", "认证入口", ("login", "signin", "register", "signup", "logout", "auth", "captcha", "password"), 0.82),
    ("account", "用户中心", ("user", "member", "profile", "account", "student", "teacher", "personal"), 0.78),
    ("admin", "管理后台", ("admin", "manage", "console", "backend", "dashboard", "system"), 0.86),
    ("commerce", "订单/交易", ("order", "cart", "pay", "payment", "product", "goods", "checkout"), 0.72),
    ("file_transfer", "文件传输", ("upload", "download", "file", "attachment", "avatar", "image", "excel", "import", "export"), 0.78),
    ("search", "搜索筛选", ("search", "query", "keyword", "filter", "category", "list"), 0.68),
    ("api", "接口服务", ("/api/", "graphql", "swagger", "openapi", "rest", "ajax", ".json"), 0.72),
    ("form", "业务表单", ("feedback", "contact", "message", "comment", "apply", "submit", "form"), 0.66),
    ("content", "内容详情", ("news", "article", "detail", "content", "notice", "info"), 0.56),
)

STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
AUTH_HINTS = ("token", "session", "cookie", "jwt", "authorization", "bearer", "user_id", "uid", "account")


def build_feature_map(safe_context: dict[str, Any]) -> list[dict[str, Any]]:
    """从已有攻击面证据中提炼功能点，供 LLM 做业务假设。"""

    surface = safe_context.get("attack_surface_hints") if isinstance(safe_context.get("attack_surface_hints"), dict) else {}
    endpoints = [item for item in surface.get("recent_endpoints", []) if isinstance(item, dict)]
    parameters = [item for item in surface.get("parameters", []) if isinstance(item, dict)]
    imported_requests = safe_context.get("imported_requests") if isinstance(safe_context.get("imported_requests"), list) else []
    semantic_hints = safe_context.get("semantic_hints") if isinstance(safe_context.get("semantic_hints"), dict) else {}
    drafts: dict[str, FeatureDraft] = {}

    for endpoint in endpoints:
        url = str(endpoint.get("url") or "")
        method = str(endpoint.get("method") or "GET").upper()
        source = str(endpoint.get("source") or "unknown")
        if not url:
            continue
        category, name, confidence = classify_url(url)
        key = feature_key(category, url)
        draft = drafts.setdefault(key, FeatureDraft(key, name, category, confidence))
        draft.confidence = max(draft.confidence, confidence)
        append_unique(draft.evidence, f"发现 endpoint: {method} {url}")
        append_endpoint(draft, {"method": method, "url": url, "source": source})
        for name_from_query in parameter_names_from_url(url):
            draft.parameters.add(name_from_query)
        lowered = url.lower()
        draft.auth_required_guess = draft.auth_required_guess or any(token in lowered for token in AUTH_HINTS)
        draft.state_changing_guess = draft.state_changing_guess or method in STATE_CHANGING_METHODS

    merge_semantic_hints(drafts, semantic_hints)

    parameter_index = {str(item.get("name") or "").strip() for item in parameters if item.get("name")}
    if parameter_index:
        target = drafts.setdefault(
            "feature-parameters",
            FeatureDraft("feature-parameters", "参数化接口", "api", 0.58),
        )
        target.parameters.update(parameter_index)
        append_unique(target.evidence, "发现参数: " + "、".join(sorted(parameter_index)[:12]))
        if any(name.lower() in AUTH_HINTS for name in parameter_index):
            target.auth_required_guess = True

    for request in imported_requests[:20]:
        if not isinstance(request, dict):
            continue
        url = str(request.get("url") or "")
        if not url:
            continue
        method = str(request.get("method") or "GET").upper()
        category, name, confidence = classify_url(url)
        key = feature_key(category, url)
        draft = drafts.setdefault(key, FeatureDraft(key, name, category, max(confidence, 0.82)))
        append_unique(draft.evidence, f"导入认证流量: {method} {url}")
        append_endpoint(draft, {"method": method, "url": url, "source": "traffic_import"})
        draft.auth_required_guess = True
        draft.state_changing_guess = draft.state_changing_guess or method in STATE_CHANGING_METHODS

    return [serialize_feature(item, index) for index, item in enumerate(rank_features(drafts.values()), start=1)]


def merge_semantic_hints(drafts: dict[str, FeatureDraft], semantic_hints: dict[str, Any]) -> None:
    for page in semantic_list(semantic_hints, "pages"):
        url = str(page.get("url") or "")
        title = str(page.get("title") or "").strip()
        if not url or not title:
            continue
        draft = ensure_draft(drafts, url)
        append_unique(draft.page_titles, title)
        append_unique(draft.evidence, f"页面标题: {title}")

    for control in semantic_list(semantic_hints, "controls"):
        url = str(control.get("url") or "")
        text = str(control.get("text") or "").strip()
        if not url or not text:
            continue
        draft = ensure_draft(drafts, url)
        append_unique(draft.ui_texts, text)

    for form in semantic_list(semantic_hints, "forms"):
        url = str(form.get("url") or "")
        method = str(form.get("method") or "GET").upper()
        if not url:
            continue
        draft = ensure_draft(drafts, url)
        append_endpoint(draft, {"method": method, "url": url, "source": "form"})
        append_unique(draft.evidence, f"发现表单: {method} {url}")
        draft.state_changing_guess = draft.state_changing_guess or method in STATE_CHANGING_METHODS
        for button in form.get("buttons", []) if isinstance(form.get("buttons"), list) else []:
            append_unique(draft.ui_texts, str(button))
        for field in form.get("fields", []) if isinstance(form.get("fields"), list) else []:
            if not isinstance(field, dict):
                continue
            name = str(field.get("name") or "").strip()
            if name:
                draft.parameters.add(name)
            append_form_field(draft, field)

    for context in semantic_list(semantic_hints, "js_api_contexts"):
        url = str(context.get("url") or "")
        if not url:
            continue
        draft = ensure_draft(drafts, url)
        append_endpoint(draft, {"method": "GET", "url": url, "source": "javascript"})
        append_unique(draft.evidence, f"JS 调用: {context.get('call') or 'unknown'} -> {url}")
        append_js_context(draft, context)
        for name_from_query in parameter_names_from_url(url):
            draft.parameters.add(name_from_query)

    for schema_item in semantic_list(semantic_hints, "response_schemas"):
        merge_schema(drafts, schema_item, source_label="响应 JSON")

    for schema_item in semantic_list(semantic_hints, "request_schemas"):
        merge_schema(drafts, schema_item, source_label="请求 JSON")


def semantic_list(semantic_hints: dict[str, Any], key: str) -> list[dict[str, Any]]:
    values = semantic_hints.get(key)
    return [item for item in values if isinstance(item, dict)] if isinstance(values, list) else []


def ensure_draft(drafts: dict[str, FeatureDraft], url: str) -> FeatureDraft:
    category, name, confidence = classify_url(url)
    key = feature_key(category, url)
    draft = drafts.setdefault(key, FeatureDraft(key, name, category, confidence))
    draft.confidence = max(draft.confidence, confidence)
    return draft


def append_form_field(draft: FeatureDraft, field: dict[str, Any]) -> None:
    name = str(field.get("name") or "").strip()
    if not name:
        return
    item = {
        "name": name,
        "location": field.get("location"),
        "inferred_type": field.get("inferred_type"),
        "field_type": field.get("field_type"),
        "label": field.get("label"),
        "placeholder": field.get("placeholder"),
    }
    if not any(existing.get("name") == item["name"] for existing in draft.form_fields):
        draft.form_fields.append(item)


def append_js_context(draft: FeatureDraft, context: dict[str, Any]) -> None:
    item = {
        "url": context.get("url"),
        "source": context.get("source"),
        "call": context.get("call"),
        "snippet": context.get("snippet"),
    }
    key = (item["url"], item["source"], item["call"])
    if not any((existing.get("url"), existing.get("source"), existing.get("call")) == key for existing in draft.js_contexts):
        draft.js_contexts.append(item)


def merge_schema(drafts: dict[str, FeatureDraft], schema_item: dict[str, Any], source_label: str) -> None:
    url = str(schema_item.get("url") or "")
    schema = schema_item.get("schema") if isinstance(schema_item.get("schema"), dict) else {}
    if not url or not schema:
        return
    draft = ensure_draft(drafts, url)
    for path in schema.get("field_paths", []) if isinstance(schema.get("field_paths"), list) else []:
        draft.response_schema_fields.add(str(path))
    for path in schema.get("sensitive_field_hints", []) if isinstance(schema.get("sensitive_field_hints"), list) else []:
        draft.sensitive_fields.add(str(path))
    fields = sorted(draft.response_schema_fields)[:8]
    if fields:
        append_unique(draft.evidence, f"{source_label} 字段: " + "、".join(fields))


def classify_url(url: str) -> tuple[str, str, float]:
    lowered = url.lower()
    for category, name, tokens, confidence in FEATURE_RULES:
        if any(token in lowered for token in tokens):
            return category, name, confidence
    return "unknown", "未知功能", 0.42


def feature_key(category: str, url: str) -> str:
    parsed = urlparse(url)
    parts = [part for part in parsed.path.split("/") if part]
    if category == "api" and len(parts) >= 2:
        return f"feature-{category}-{parts[0]}-{parts[1]}".lower()
    if parts:
        return f"feature-{category}-{parts[0]}".lower()
    return f"feature-{category}-root"


def parameter_names_from_url(url: str) -> list[str]:
    parsed = urlparse(url)
    return [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True) if name]


def append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def append_endpoint(draft: FeatureDraft, endpoint: dict[str, Any]) -> None:
    key = (endpoint.get("method"), endpoint.get("url"))
    if any((item.get("method"), item.get("url")) == key for item in draft.endpoints):
        return
    draft.endpoints.append(endpoint)


def rank_features(features: Any) -> list[FeatureDraft]:
    category_weight = {
        "auth": 0,
        "account": 1,
        "admin": 2,
        "api": 3,
        "file_transfer": 4,
        "commerce": 5,
        "form": 6,
        "search": 7,
        "content": 8,
        "unknown": 9,
    }
    return sorted(
        features,
        key=lambda item: (
            category_weight.get(item.category, 99),
            -item.confidence,
            item.name,
        ),
    )


def serialize_feature(feature: FeatureDraft, index: int) -> dict[str, Any]:
    return {
        "feature_id": f"{feature.key}-{index}",
        "name": feature.name,
        "category": feature.category,
        "description": describe_feature(feature),
        "confidence": round(feature.confidence, 2),
        "evidence": feature.evidence[:8],
        "semantic_evidence": {
            "page_titles": feature.page_titles[:6],
            "ui_texts": feature.ui_texts[:10],
            "form_fields": feature.form_fields[:12],
            "js_contexts": feature.js_contexts[:8],
            "response_schema_fields": sorted(feature.response_schema_fields)[:20],
            "sensitive_field_hints": sorted(feature.sensitive_fields)[:12],
        },
        "endpoints": feature.endpoints[:12],
        "parameters": sorted(feature.parameters)[:20],
        "auth_required_guess": feature.auth_required_guess,
        "state_changing_guess": feature.state_changing_guess,
    }


def describe_feature(feature: FeatureDraft) -> str:
    parts = [f"{feature.name}功能"]
    if feature.parameters:
        parts.append("包含参数 " + "、".join(sorted(feature.parameters)[:6]))
    if feature.page_titles:
        parts.append("来源页面标题「" + "、".join(feature.page_titles[:2]) + "」")
    if feature.ui_texts:
        parts.append("相关控件「" + "、".join(feature.ui_texts[:3]) + "」")
    field_names = [str(item.get("name")) for item in feature.form_fields if item.get("name")]
    if field_names:
        parts.append("表单字段 " + "、".join(field_names[:6]))
    if feature.js_contexts:
        sources = [short_source(str(item.get("source") or "")) for item in feature.js_contexts[:3]]
        sources = [item for item in sources if item]
        if sources:
            parts.append("由 JS 来源 " + "、".join(sources) + " 调用")
    if feature.sensitive_fields:
        parts.append("响应疑似包含敏感字段 " + "、".join(sorted(feature.sensitive_fields)[:5]))
    elif feature.response_schema_fields:
        parts.append("响应字段 " + "、".join(sorted(feature.response_schema_fields)[:5]))
    return "，".join(parts) + "。"


def short_source(source: str) -> str:
    parsed = urlparse(source)
    if parsed.path:
        return parsed.path.rsplit("/", 1)[-1] or parsed.path
    return source
