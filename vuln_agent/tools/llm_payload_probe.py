from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from urllib.request import Request, urlopen

from vuln_agent.safety import RiskLevel, classify_discovered_url
from vuln_agent.safety.scope import AssetScopeStatus
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec
from vuln_agent.tools.recon import USER_AGENT, decode_body


SAFE_METHODS = {"GET", "HEAD"}
MAX_PAYLOAD_LENGTH = 200
MAX_PROBES = 30
BLOCKED_PAYLOAD_PATTERNS = (
    re.compile(r"(?i)(sleep\s*\(|benchmark\s*\(|waitfor\s+delay|pg_sleep|dbms_pipe)"),
    re.compile(r"(?i)(union\s+select|into\s+outfile|load_file\s*\()"),
    re.compile(r"(?i)(<!entity|<!doctype|system\s+[\"']file:|expect://|gopher://)"),
)


@dataclass(frozen=True)
class ProbeResponse:
    status_code: int
    headers: dict[str, str]
    body: str


class LLMPayloadProbeTool(BaseTool):
    spec = ToolSpec(
        name="llm_payload_probe",
        description=(
            "Execute LLM-generated low-risk verification probes against in-scope URLs. "
            "The LLM designs payloads; the tool enforces safe methods, scope, and evidence extraction."
        ),
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=25,
        requires_approval=True,
        active_target_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        raw_probes = raw_input.get("probes")
        if isinstance(raw_probes, dict):
            probes = [raw_probes]
        elif isinstance(raw_probes, list):
            probes = [item for item in raw_probes if isinstance(item, dict)]
        else:
            probes = []
        normalized = []
        for item in probes[:MAX_PROBES]:
            url = clean_string(item.get("url") or raw_input.get("url") or raw_input.get("target"))
            if not url:
                continue
            method = clean_string(item.get("method") or "GET").upper()
            parameter = clean_string(item.get("parameter"))
            payload = clean_string(item.get("payload") or item.get("marker"))
            if not payload:
                continue
            normalized.append(
                {
                    "url": url,
                    "method": method,
                    "parameter": parameter,
                    "payload": payload[:MAX_PAYLOAD_LENGTH],
                    "vulnerability_type": clean_string(item.get("vulnerability_type")) or "generic",
                    "expected_observation": clean_string(item.get("expected_observation")) or "",
                    "headers": normalize_headers(item.get("headers")),
                }
            )
        if not normalized:
            raise ValueError("probes must include at least one url and payload.")
        return {"probes": normalized}

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        observations: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        for probe in tool_input["probes"]:
            safety_error = validate_probe_safety(probe, context)
            if safety_error:
                errors.append({"probe": redact_probe(probe), "error": safety_error})
                continue
            test_url = build_test_url(probe)
            try:
                baseline = send_request(probe["url"], probe["method"], {}, self.spec.timeout_seconds)
                tested = send_request(test_url, probe["method"], probe["headers"], self.spec.timeout_seconds)
            except Exception as exc:
                errors.append(
                    {
                        "probe": redact_probe(probe),
                        "test_url": test_url,
                        "error": classify_probe_error(exc),
                    }
                )
                continue
            evidence = analyze_probe_response(probe, test_url, baseline, tested)
            observations.append(
                {
                    "type": "llm_payload_probe_result",
                    "value": evidence,
                    "confidence": evidence["confidence_score"],
                }
            )
            if evidence["finding_status"] in {"probable", "confirmed"}:
                findings.append(
                    {
                        "title": f"LLM-guided {probe['vulnerability_type']} probe produced evidence",
                        "severity": evidence["severity"],
                        "confidence": evidence["finding_status"],
                        "status": evidence["finding_status"],
                        "url": test_url,
                        "evidence": evidence,
                        "verification_note": evidence["summary"],
                    }
                )
        output = {
            "observations": observations,
            "findings": findings,
            "errors": errors,
            "summary": {
                "probes": len(tool_input["probes"]),
                "observations": len(observations),
                "findings": len(findings),
                "errors": len(errors),
                "research_patterns": summarize_probe_patterns(observations, errors),
            },
        }
        if not observations and errors:
            return ToolResult.error(
                ToolErrorType.NETWORK_ERROR,
                "所有 LLM payload probe 均未成功完成。",
                output=output,
            )
        return ToolResult.ok(output=output)


def validate_probe_safety(probe: dict[str, Any], context: ToolCallContext) -> str | None:
    if probe["method"] not in SAFE_METHODS:
        return f"method {probe['method']} is not allowed for low-risk probing"
    if classify_discovered_url(probe["url"], context.scope) != AssetScopeStatus.IN_SCOPE:
        return "url is out of scope for active probing"
    payload = probe["payload"]
    if len(payload) > MAX_PAYLOAD_LENGTH:
        return "payload is too long"
    for pattern in BLOCKED_PAYLOAD_PATTERNS:
        if pattern.search(payload):
            return "payload contains blocked high-risk pattern"
    return None


def build_test_url(probe: dict[str, Any]) -> str:
    parsed = urlparse(probe["url"])
    query = parse_qsl(parsed.query, keep_blank_values=True)
    parameter = probe.get("parameter")
    if parameter:
        seen = False
        mutated = []
        for name, value in query:
            if name == parameter:
                mutated.append((name, probe["payload"]))
                seen = True
            else:
                mutated.append((name, value))
        if not seen:
            mutated.append((parameter, probe["payload"]))
    else:
        mutated = [*query, ("vuln_agent_probe", probe["payload"])]
    return urlunparse(parsed._replace(query=urlencode(mutated)))


def send_request(url: str, method: str, headers: dict[str, str], timeout: int) -> ProbeResponse:
    request = Request(
        url,
        method=method,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/json,*/*", **headers},
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = b"" if method == "HEAD" else response.read(512 * 1024)
            return ProbeResponse(
                status_code=response.status,
                headers={key.lower(): value for key, value in response.headers.items()},
                body=decode_body(raw, response.headers),
            )
    except HTTPError as exc:
        body = b"" if method == "HEAD" else exc.read(512 * 1024)
        return ProbeResponse(
            status_code=exc.code,
            headers={key.lower(): value for key, value in exc.headers.items()},
            body=decode_body(body, exc.headers),
        )
    except URLError as exc:
        reason = exc.reason if hasattr(exc, "reason") else exc
        raise ConnectionError(str(reason)) from exc


def analyze_probe_response(
    probe: dict[str, Any],
    test_url: str,
    baseline: ProbeResponse,
    tested: ProbeResponse,
) -> dict[str, Any]:
    payload = probe["payload"]
    decoded_body = html.unescape(tested.body)
    reflected_raw = payload in tested.body
    reflected_decoded = payload in decoded_body
    context = classify_reflection_context(tested.body, payload)
    status_changed = baseline.status_code != tested.status_code
    body_delta = abs(len(tested.body) - len(baseline.body))
    confidence_score = 0.2
    status = "informational"
    severity = "low"
    if reflected_raw or reflected_decoded:
        confidence_score = 0.65
        status = "probable"
        severity = "medium" if probe["vulnerability_type"].lower() in {"xss", "sqli", "xxe", "ssrf"} else "low"
    if reflected_raw and context in {"script", "html_tag", "event_handler", "attribute"}:
        confidence_score = 0.85
        status = "confirmed"
    if not (reflected_raw or reflected_decoded) and (status_changed or body_delta > 100):
        confidence_score = 0.45
        status = "needs_review"
    excerpt = extract_excerpt(tested.body, payload)
    return {
        "tool": "llm_payload_probe",
        "vulnerability_type": probe["vulnerability_type"],
        "url": test_url,
        "parameter": probe.get("parameter"),
        "payload": payload,
        "expected_observation": probe.get("expected_observation"),
        "baseline_status": baseline.status_code,
        "test_status": tested.status_code,
        "status_changed": status_changed,
        "body_length_delta": body_delta,
        "response_class": classify_response_pattern(
            baseline.status_code,
            tested.status_code,
            body_delta,
            reflected_raw,
            reflected_decoded,
        ),
        "payload_reflected_raw": reflected_raw,
        "payload_reflected_after_html_decode": reflected_decoded,
        "reflection_context": context,
        "response_excerpt": excerpt,
        "finding_status": status,
        "severity": severity,
        "confidence_score": confidence_score,
        "summary": summarize_evidence(status, context, reflected_raw, reflected_decoded),
    }


def classify_response_pattern(
    baseline_status: int,
    test_status: int,
    body_delta: int,
    reflected_raw: bool,
    reflected_decoded: bool,
) -> str:
    if test_status >= 500 and baseline_status < 500:
        return "server_error_triggered"
    if test_status in {403, 406, 418, 429} and baseline_status != test_status:
        return "possible_filter_or_waf"
    if baseline_status != test_status:
        return "status_changed"
    if reflected_raw:
        return "raw_reflection"
    if reflected_decoded:
        return "decoded_reflection"
    if body_delta > 100:
        return "body_changed"
    return "no_obvious_difference"


def summarize_probe_patterns(
    observations: list[dict[str, Any]],
    errors: list[dict[str, Any]],
) -> dict[str, Any]:
    classes: dict[str, int] = {}
    parameters: dict[str, dict[str, int]] = {}
    for item in observations:
        value = item.get("value") if isinstance(item.get("value"), dict) else {}
        response_class = str(value.get("response_class") or "unknown")
        classes[response_class] = classes.get(response_class, 0) + 1
        parameter = str(value.get("parameter") or "-")
        bucket = parameters.setdefault(parameter, {})
        bucket[response_class] = bucket.get(response_class, 0) + 1
    if errors:
        classes["probe_error"] = classes.get("probe_error", 0) + len(errors)
    return {
        "response_classes": classes,
        "by_parameter": parameters,
        "errors": len(errors),
    }


def classify_reflection_context(body: str, payload: str) -> str:
    index = body.find(payload)
    if index < 0:
        index = html.unescape(body).find(payload)
    if index < 0:
        return "not_reflected"
    before = body[max(0, index - 120):index].lower()
    after = body[index:index + 120].lower()
    window = before + after
    if "<script" in before and "</script" in after:
        return "script"
    if re.search(r"on[a-z]+\s*=\s*['\"]?[^>]*$", before):
        return "event_handler"
    if re.search(r"<[a-z][^>]*$", before) and ">" in after:
        return "attribute"
    if "<" in payload or ">" in payload:
        return "html_tag"
    if "href=" in before or "src=" in before:
        return "url_attribute"
    if "{" in window and "}" in window:
        return "json_or_script_data"
    return "text"


def extract_excerpt(body: str, payload: str, radius: int = 160) -> str:
    index = body.find(payload)
    if index < 0:
        decoded = html.unescape(body)
        index = decoded.find(payload)
        body = decoded
    if index < 0:
        return body[: min(len(body), radius)]
    return body[max(0, index - radius): index + len(payload) + radius]


def summarize_evidence(status: str, context: str, reflected_raw: bool, reflected_decoded: bool) -> str:
    if status == "confirmed":
        return f"payload 在 {context} 上下文中原样反射，具备可验证执行风险。"
    if reflected_raw:
        return f"payload 在响应中原样反射，上下文为 {context}，需要人工复核是否可执行。"
    if reflected_decoded:
        return f"payload 经 HTML 解码后可见，原始响应可能存在编码或过滤，需复核上下文。"
    if status == "needs_review":
        return "payload 未直接反射，但响应状态或正文长度发生明显变化，需要进一步分析差异。"
    return "未观察到明确漏洞证据。"


def classify_probe_error(exc: Exception) -> str:
    text = str(exc)
    if "timed out" in text.lower():
        return "请求超时，无法判断 payload 效果。"
    if "reset" in text.lower() or "10054" in text:
        return "连接被远端重置，原因未确认；可能是服务异常、过滤策略或网络中断。"
    return f"请求失败：{text[:200]}"


def redact_probe(probe: dict[str, Any]) -> dict[str, Any]:
    return {
        "url": probe.get("url"),
        "method": probe.get("method"),
        "parameter": probe.get("parameter"),
        "vulnerability_type": probe.get("vulnerability_type"),
    }


def clean_string(value: Any) -> str:
    return str(value or "").strip()


def normalize_headers(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    headers = {}
    for key, item in value.items():
        name = clean_string(key)
        if name.lower() in {"host", "content-length", "transfer-encoding"}:
            continue
        if name:
            headers[name] = clean_string(item)[:500]
    return headers
