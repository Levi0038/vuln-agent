from __future__ import annotations

import json
from typing import Any


SENSITIVE_FIELD_TOKENS = (
    "phone",
    "mobile",
    "tel",
    "email",
    "mail",
    "idcard",
    "identity",
    "password",
    "passwd",
    "token",
    "secret",
    "session",
    "cookie",
    "address",
    "realname",
)


def infer_json_schema_summary(value: Any, max_fields: int = 40) -> dict[str, Any] | None:
    """从 JSON 值中提取轻量字段结构，避免把完整响应体放入 LLM 上下文。"""

    loaded = load_json_value(value)
    if loaded is None:
        return None
    fields: list[dict[str, str]] = []
    walk_json_schema(loaded, "$", fields, max_fields)
    field_paths = [item["path"] for item in fields]
    sensitive_fields = [
        path
        for path in field_paths
        if any(token in path.lower().replace("_", "") for token in SENSITIVE_FIELD_TOKENS)
    ]
    return {
        "root_type": type_name(loaded),
        "fields": fields[:max_fields],
        "field_paths": field_paths[:max_fields],
        "sensitive_field_hints": sensitive_fields[:12],
        "truncated": len(fields) >= max_fields,
    }


def load_json_value(value: Any) -> Any | None:
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or text[0] not in "{[":
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def walk_json_schema(value: Any, path: str, fields: list[dict[str, str]], max_fields: int) -> None:
    if len(fields) >= max_fields:
        return
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}" if path != "$" else f"$.{key}"
            fields.append({"path": child_path, "type": type_name(child)})
            walk_json_schema(child, child_path, fields, max_fields)
            if len(fields) >= max_fields:
                return
    elif isinstance(value, list):
        sample = next((item for item in value if item is not None), None)
        item_path = f"{path}[]"
        fields.append({"path": item_path, "type": type_name(sample)})
        walk_json_schema(sample, item_path, fields, max_fields)


def type_name(value: Any) -> str:
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int) and not isinstance(value, bool):
        return "integer"
    if isinstance(value, float):
        return "number"
    if value is None:
        return "null"
    return "string"
