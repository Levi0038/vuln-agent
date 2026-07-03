from __future__ import annotations

from typing import Any

from vuln_agent.analysis.json_schema import infer_json_schema_summary


def build_semantic_hints_from_observations(observations: list[dict[str, Any]], max_items: int = 40) -> dict[str, Any]:
    """把原始 observation 压缩成适合 LLM 使用的功能语义线索。"""

    pages: list[dict[str, Any]] = []
    forms: list[dict[str, Any]] = []
    controls: list[dict[str, Any]] = []
    js_api_contexts: list[dict[str, Any]] = []
    response_schemas: list[dict[str, Any]] = []
    request_schemas: list[dict[str, Any]] = []

    for observation in observations:
        obs_type = str(observation.get("type") or "")
        value = observation_value(observation)
        if obs_type == "web_probe":
            add_page(pages, value.get("url"), value.get("title"), "web_probe", max_items)
            schema = value.get("response_schema") if isinstance(value.get("response_schema"), dict) else None
            if schema:
                append_unique_dict(
                    response_schemas,
                    {"url": value.get("url"), "source": "web_probe", "schema": schema},
                    ("url", "source"),
                    max_items,
                )
        elif obs_type == "crawl_summary":
            add_page(pages, value.get("url"), value.get("title"), "crawl_summary", max_items)
            for text in value.get("control_texts", []) if isinstance(value.get("control_texts"), list) else []:
                append_unique_dict(
                    controls,
                    {"url": value.get("url"), "text": text, "source": "crawl_summary"},
                    ("url", "text"),
                    max_items,
                )
            for form in value.get("forms", []) if isinstance(value.get("forms"), list) else []:
                if isinstance(form, dict):
                    append_unique_dict(forms, normalize_form(form, value.get("url")), ("method", "url"), max_items)
            for context in value.get("api_contexts", []) if isinstance(value.get("api_contexts"), list) else []:
                if isinstance(context, dict):
                    append_unique_dict(js_api_contexts, normalize_js_context(context), ("url", "source", "call"), max_items)
        elif obs_type == "javascript_api_summary":
            for context in value.get("contexts", []) if isinstance(value.get("contexts"), list) else []:
                if isinstance(context, dict):
                    append_unique_dict(js_api_contexts, normalize_js_context(context), ("url", "source", "call"), max_items)
        elif obs_type == "imported_http_request":
            schema = infer_json_schema_summary(value.get("body"))
            if schema:
                append_unique_dict(
                    request_schemas,
                    {"url": value.get("url"), "source": "imported_http_request", "schema": schema},
                    ("url", "source"),
                    max_items,
                )

    return {
        "pages": pages[:max_items],
        "forms": forms[:max_items],
        "controls": controls[:max_items],
        "js_api_contexts": js_api_contexts[:max_items],
        "response_schemas": response_schemas[:max_items],
        "request_schemas": request_schemas[:max_items],
    }


def observation_value(observation: dict[str, Any]) -> dict[str, Any]:
    value = observation.get("value")
    if isinstance(value, dict):
        return value
    value_json = observation.get("value_json")
    if isinstance(value_json, dict):
        return value_json
    return {}


def add_page(pages: list[dict[str, Any]], url: Any, title: Any, source: str, max_items: int) -> None:
    title_text = normalize_text(title)
    if not url or not title_text:
        return
    append_unique_dict(pages, {"url": url, "title": title_text, "source": source}, ("url", "title"), max_items)


def normalize_form(form: dict[str, Any], page_url: Any) -> dict[str, Any]:
    parameters = []
    for parameter in form.get("parameters", []) if isinstance(form.get("parameters"), list) else []:
        if not isinstance(parameter, dict):
            continue
        parameters.append(
            {
                "name": parameter.get("name"),
                "location": parameter.get("location"),
                "inferred_type": parameter.get("inferred_type"),
                "field_type": parameter.get("field_type"),
                "label": normalize_text(parameter.get("label")),
                "placeholder": normalize_text(parameter.get("placeholder")),
            }
        )
    return {
        "page_url": page_url,
        "method": form.get("method"),
        "url": form.get("url"),
        "fields": parameters[:30],
        "buttons": [normalize_text(item) for item in form.get("buttons", []) if normalize_text(item)][:12],
    }


def normalize_js_context(context: dict[str, Any]) -> dict[str, Any]:
    return {
        "url": context.get("url"),
        "source": context.get("source"),
        "call": context.get("call"),
        "snippet": normalize_text(context.get("snippet"))[:240],
    }


def append_unique_dict(
    items: list[dict[str, Any]],
    value: dict[str, Any],
    key_fields: tuple[str, ...],
    max_items: int,
) -> None:
    if len(items) >= max_items:
        return
    key = tuple(value.get(field) for field in key_fields)
    if any(tuple(item.get(field) for field in key_fields) == key for item in items):
        return
    items.append(value)


def normalize_text(value: Any) -> str:
    return " ".join(str(value or "").split())
