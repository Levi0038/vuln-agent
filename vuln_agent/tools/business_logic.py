from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from urllib.request import Request, urlopen

from vuln_agent.auth import AuthProfile
from vuln_agent.safety import RiskLevel, classify_discovered_url
from vuln_agent.safety.scope import AssetScopeStatus
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolErrorType, ToolResult, ToolSpec
from vuln_agent.tools.crawl import infer_parameter_type
from vuln_agent.tools.recon import USER_AGENT, decode_body, normalize_url


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
ID_PARAMETER_TYPES = {"id_object"}
PRIVILEGED_PATH_TOKENS = ("admin", "manage", "internal", "debug", "config")
AUTH_IDENTITY_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
}
SENSITIVE_BODY_PATTERNS = (
    re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|secret|password)\b"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
)
TOKEN_NAME_PATTERN = re.compile(r"(?i)(csrf|xsrf|token|nonce|authenticity)")
TOKEN_JSON_PATTERN = re.compile(
    r'(?i)["\'](?P<name>[a-z0-9_.-]*(?:csrf|xsrf|token|nonce|authenticity)[a-z0-9_.-]*)["\']\s*:\s*["\'](?P<value>[^"\']+)["\']'
)
TOKEN_INPUT_PATTERN = re.compile(
    r'(?is)name=["\'](?P<name>[a-z0-9_.-]*(?:csrf|xsrf|token|nonce|authenticity)[a-z0-9_.-]*)["\'][^>]*value=["\'](?P<value>[^"\']+)["\']'
)
MASS_ASSIGNMENT_PROBES = (
    ("is_admin", "true"),
    ("admin", "true"),
    ("role", "admin"),
    ("role_id", "1"),
    ("permission", "admin"),
    ("permissions", "admin"),
    ("tenant_id", "1"),
    ("org_id", "1"),
    ("owner_id", "1"),
    ("account_id", "1"),
    ("status", "active"),
    ("balance", "999999"),
    ("price", "0"),
)


@dataclass(frozen=True)
class ReplayResponse:
    profile: str
    url: str
    method: str
    status_code: int
    headers: dict[str, str]
    body: str

    @property
    def body_hash(self) -> str:
        return hashlib.sha256(self.body.encode("utf-8", errors="replace")).hexdigest()

    @property
    def signature(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "body_hash": self.body_hash,
            "body_length": len(self.body),
            "content_type": self.headers.get("content-type", ""),
        }


class BusinessLogicTool(BaseTool):
    spec = ToolSpec(
        name="business_logic",
        description="Replay safe API requests with multiple auth profiles and compare authorization behavior.",
        risk_level=RiskLevel.ACTIVE,
        timeout_seconds=45,
        requires_approval=True,
        active_target_required=True,
    )

    def validate_input(self, raw_input: dict[str, Any]) -> dict[str, Any]:
        url = normalize_url(raw_input)
        endpoints = raw_input.get("endpoints", [])
        if not isinstance(endpoints, list):
            endpoints = []
        profile_names = raw_input.get("profile_names", [])
        if not isinstance(profile_names, list):
            profile_names = []
        return {
            "url": url,
            "endpoints": [normalize_endpoint(item) for item in endpoints if isinstance(item, dict)],
            "profile_names": [str(item) for item in profile_names],
            "allow_unsafe_methods": bool(raw_input.get("allow_unsafe_methods", False)),
            "parameter_mutation": bool(raw_input.get("parameter_mutation", True)),
            "max_mutations_per_endpoint": int(raw_input.get("max_mutations_per_endpoint", 3)),
            "max_endpoints": int(raw_input.get("max_endpoints", 100)),
        }

    def run(self, tool_input: dict[str, Any], context: ToolCallContext) -> ToolResult:
        auth_profiles = context.auth_profiles or {}
        selected_names = tool_input["profile_names"] or sorted(auth_profiles)
        profiles = [auth_profiles[name] for name in selected_names if name in auth_profiles]
        endpoints = select_replay_endpoints(tool_input, context)
        if not profiles and not any(has_authenticated_replay_context(item) for item in endpoints):
            return ToolResult.skipped(
                ToolErrorType.PERMISSION_DENIED,
                "business_logic requires at least one auth profile or an imported authenticated request.",
            )

        findings: list[dict[str, Any]] = []
        observations: list[dict[str, Any]] = []
        replayed = 0
        skipped_unsafe = 0
        skipped_without_auth_context = 0
        token_cache: dict[str, dict[str, str]] = {profile.name: {} for profile in profiles}
        for endpoint in endpoints[: tool_input["max_endpoints"]]:
            method = str(endpoint.get("method", "GET")).upper()
            if method not in SAFE_METHODS and not tool_input["allow_unsafe_methods"]:
                skipped_unsafe += 1
                continue
            replay_profiles = profiles or captured_auth_profiles(endpoint)
            if not replay_profiles:
                skipped_without_auth_context += 1
                continue
            for profile in replay_profiles:
                token_cache.setdefault(profile.name, {})
            responses = replay_endpoint(endpoint, replay_profiles, self.spec.timeout_seconds, token_cache)
            unauth_response = replay_request(
                endpoint["url"],
                method,
                "unauthenticated",
                strip_identity_headers(endpoint.get("headers") if isinstance(endpoint.get("headers"), dict) else {}),
                self.spec.timeout_seconds,
                str(endpoint.get("body") or ""),
            )
            replayed += len(responses) + 1
            observations.append(
                build_difference_observation(endpoint["url"], method, responses, unauth_response)
            )
            findings.extend(check_unauthorized_api(endpoint, responses, unauth_response))
            findings.extend(check_authz_differences(endpoint, responses, replay_profiles))
            findings.extend(check_sensitive_leakage(endpoint, responses, unauth_response))
            if tool_input["parameter_mutation"]:
                findings.extend(
                    run_parameter_mutations(
                        endpoint,
                        replay_profiles[0],
                        self.spec.timeout_seconds,
                        tool_input["max_mutations_per_endpoint"],
                        token_cache.setdefault(replay_profiles[0].name, {}),
                    )
                )

        observations.append(
            {
                "type": "business_logic_summary",
                "value": {
                    "profiles": [profile.public_dict() for profile in profiles],
                    "replay_mode": replay_mode(profiles),
                    "endpoints_considered": len(endpoints),
                    "requests_replayed": replayed,
                    "skipped_unsafe_methods": skipped_unsafe,
                    "skipped_without_auth_context": skipped_without_auth_context,
                    "findings": len(findings),
                },
                "confidence": 1.0,
            }
        )
        return ToolResult.ok(
            output={"findings": findings, "observations": observations},
            stdout="\n".join(f"{item['severity']} {item['title']} {item.get('url')}" for item in findings),
        )


def normalize_endpoint(item: dict[str, Any]) -> dict[str, Any]:
    headers = item.get("headers") if isinstance(item.get("headers"), dict) else {}
    return {
        "method": str(item.get("method", "GET")).upper(),
        "url": str(item.get("url", "")).strip(),
        "endpoint_id": item.get("endpoint_id") or item.get("id"),
        "headers": {str(key): str(value) for key, value in headers.items()},
        "body": str(item.get("body") or ""),
        "request_source": item.get("request_source") or item.get("source"),
    }


def select_replay_endpoints(tool_input: dict[str, Any], context: ToolCallContext) -> list[dict[str, Any]]:
    raw_endpoints = [
        item for item in tool_input["endpoints"] if item.get("url") and in_scope(str(item["url"]), context)
    ]
    if raw_endpoints:
        return raw_endpoints
    return [{"method": "GET", "url": tool_input["url"], "endpoint_id": None}]


def has_authenticated_replay_context(endpoint: dict[str, Any]) -> bool:
    headers = endpoint.get("headers") if isinstance(endpoint.get("headers"), dict) else {}
    return has_identity_headers(headers)


def captured_auth_profiles(endpoint: dict[str, Any]) -> list[AuthProfile]:
    if not has_authenticated_replay_context(endpoint):
        return []
    return [AuthProfile(name="captured_authenticated", headers={}, role="captured")]


def replay_mode(profiles: list[AuthProfile]) -> str:
    if len(profiles) >= 2:
        return "multi_profile"
    if len(profiles) == 1:
        return "single_profile"
    return "single_authenticated_request"


def has_identity_headers(headers: dict[str, Any]) -> bool:
    return any(str(name).lower() in AUTH_IDENTITY_HEADERS for name in headers)


def strip_identity_headers(headers: dict[str, Any]) -> dict[str, str]:
    return {
        str(name): str(value)
        for name, value in headers.items()
        if str(name).lower() not in AUTH_IDENTITY_HEADERS
    }


def in_scope(url: str, context: ToolCallContext) -> bool:
    return classify_discovered_url(url, context.scope) == AssetScopeStatus.IN_SCOPE


def replay_endpoint(
    endpoint: dict[str, Any],
    profiles: list[AuthProfile],
    timeout_seconds: int,
    token_cache: dict[str, dict[str, str]],
) -> list[ReplayResponse]:
    responses = []
    for profile in profiles:
        prepared = prepare_replay_request(endpoint, profile.headers, token_cache.setdefault(profile.name, {}))
        response = replay_request(
            prepared["url"],
            prepared["method"],
            profile.name,
            prepared["headers"],
            timeout_seconds,
            prepared["body"],
        )
        update_token_cache(token_cache[profile.name], response)
        responses.append(response)
    return responses


def replay_request(
    url: str,
    method: str,
    profile_name: str,
    headers: dict[str, str],
    timeout_seconds: int,
    body: str = "",
) -> ReplayResponse:
    request_headers = build_replay_headers(headers, body)
    request_body = body.encode("utf-8") if body else None
    request = Request(url, data=request_body, headers=request_headers, method=method)
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            raw_body = response.read(512 * 1024)
            return ReplayResponse(
                profile=profile_name,
                url=url,
                method=method,
                status_code=response.status,
                headers={key.lower(): value for key, value in response.headers.items()},
                body=decode_body(raw_body, response.headers),
            )
    except HTTPError as exc:
        return ReplayResponse(
            profile=profile_name,
            url=url,
            method=method,
            status_code=exc.code,
            headers={key.lower(): value for key, value in exc.headers.items()},
            body=decode_body(exc.read(512 * 1024), exc.headers),
        )
    except (TimeoutError, URLError) as exc:
        reason = getattr(exc, "reason", exc)
        return ReplayResponse(
            profile=profile_name,
            url=url,
            method=method,
            status_code=0,
            headers={},
            body=str(reason),
        )


def prepare_replay_request(
    endpoint: dict[str, Any],
    profile_headers: dict[str, str],
    token_cache: dict[str, str],
) -> dict[str, Any]:
    endpoint_headers = endpoint.get("headers") if isinstance(endpoint.get("headers"), dict) else {}
    headers = {str(key): str(value) for key, value in endpoint_headers.items()}
    if profile_headers:
        headers = strip_identity_headers(headers)
    headers.update(profile_headers)
    url = str(endpoint["url"])
    body = str(endpoint.get("body") or "")
    url, body, headers = replace_dynamic_tokens(url, body, headers, token_cache)
    return {
        "method": str(endpoint.get("method", "GET")).upper(),
        "url": url,
        "headers": headers,
        "body": body,
    }


def build_replay_headers(headers: dict[str, str], body: str) -> dict[str, str]:
    filtered = {
        str(key): str(value)
        for key, value in headers.items()
        if key.lower() not in {"host", "content-length"}
    }
    filtered.setdefault("User-Agent", USER_AGENT)
    if body and not any(key.lower() == "content-type" for key in filtered):
        filtered["Content-Type"] = "application/x-www-form-urlencoded"
    return filtered


def replace_dynamic_tokens(
    url: str,
    body: str,
    headers: dict[str, str],
    token_cache: dict[str, str],
) -> tuple[str, str, dict[str, str]]:
    if not token_cache:
        return url, body, headers
    parsed = urlparse(url)
    query = parse_qsl(parsed.query, keep_blank_values=True)
    if query:
        query = [
            (name, replacement_token(name, token_cache) or value)
            for name, value in query
        ]
        url = urlunparse(parsed._replace(query=urlencode(query)))
    body = replace_body_tokens(body, token_cache)
    headers = {
        name: replacement_token(name, token_cache) or value
        for name, value in headers.items()
    }
    return url, body, headers


def replace_body_tokens(body: str, token_cache: dict[str, str]) -> str:
    if not body:
        return body
    form_pairs = parse_qsl(body, keep_blank_values=True)
    if form_pairs and "=" in body:
        return urlencode(
            [
                (name, replacement_token(name, token_cache) or value)
                for name, value in form_pairs
            ]
        )
    try:
        loaded = json.loads(body)
    except json.JSONDecodeError:
        return body
    replaced = replace_json_tokens(loaded, token_cache)
    return json.dumps(replaced, ensure_ascii=False, separators=(",", ":"))


def replace_json_tokens(value: Any, token_cache: dict[str, str], key_name: str = "") -> Any:
    if isinstance(value, dict):
        return {
            key: replace_json_tokens(item, token_cache, str(key))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [replace_json_tokens(item, token_cache, key_name) for item in value]
    if isinstance(value, str) and is_token_name(key_name):
        return replacement_token(key_name, token_cache) or value
    return value


def replacement_token(name: str, token_cache: dict[str, str]) -> str | None:
    if not is_token_name(name):
        return None
    lowered = name.lower()
    if lowered in token_cache:
        return token_cache[lowered]
    return next(iter(token_cache.values()), None)


def update_token_cache(token_cache: dict[str, str], response: ReplayResponse) -> None:
    for name, value in extract_tokens(response.body).items():
        token_cache[name.lower()] = value


def extract_tokens(body: str) -> dict[str, str]:
    tokens: dict[str, str] = {}
    for pattern in (TOKEN_JSON_PATTERN, TOKEN_INPUT_PATTERN):
        for match in pattern.finditer(body[:50000]):
            tokens[match.group("name").lower()] = match.group("value")
    try:
        loaded = json.loads(body)
    except json.JSONDecodeError:
        return tokens
    tokens.update(extract_json_token_values(loaded))
    return tokens


def extract_json_token_values(value: Any, key_name: str = "") -> dict[str, str]:
    tokens: dict[str, str] = {}
    if isinstance(value, dict):
        for key, item in value.items():
            tokens.update(extract_json_token_values(item, str(key)))
    elif isinstance(value, list):
        for item in value:
            tokens.update(extract_json_token_values(item, key_name))
    elif isinstance(value, str) and is_token_name(key_name):
        tokens[key_name.lower()] = value
    return tokens


def is_token_name(name: str) -> bool:
    return bool(TOKEN_NAME_PATTERN.search(name))


def build_difference_observation(
    url: str,
    method: str,
    responses: list[ReplayResponse],
    unauth_response: ReplayResponse,
) -> dict[str, Any]:
    return {
        "type": "auth_response_difference",
        "value": {
            "url": url,
            "method": method,
            "authenticated": {response.profile: response.signature for response in responses},
            "unauthenticated": unauth_response.signature,
        },
        "confidence": 0.85,
    }


def check_unauthorized_api(
    endpoint: dict[str, Any],
    responses: list[ReplayResponse],
    unauth_response: ReplayResponse,
) -> list[dict[str, Any]]:
    if unauth_response.status_code not in range(200, 300):
        return []
    if not responses:
        return []
    authenticated_success = [item for item in responses if item.status_code in range(200, 300)]
    if not authenticated_success:
        return []
    if not (looks_like_api(endpoint["url"]) or body_has_sensitive_data(unauth_response.body)):
        return []
    return [
        finding(
            "Potential unauthenticated API access",
            "high" if body_has_sensitive_data(unauth_response.body) else "medium",
            "probable",
            endpoint["url"],
            endpoint.get("endpoint_id"),
            {
                "check": "unauthenticated_api",
                "method": endpoint.get("method", "GET"),
                "unauthenticated": unauth_response.signature,
                "authenticated": {item.profile: item.signature for item in authenticated_success},
            },
        )
    ]


def check_authz_differences(
    endpoint: dict[str, Any],
    responses: list[ReplayResponse],
    profiles: list[AuthProfile],
) -> list[dict[str, Any]]:
    if len(responses) < 2:
        return []
    first = responses[0]
    findings = []
    profile_roles = {profile.name: profile.role for profile in profiles}
    for other in responses[1:]:
        same_access = both_success(first, other) and same_body(first, other)
        status_differs = first.status_code != other.status_code
        if has_id_parameter(endpoint["url"]) and same_access:
            findings.append(
                finding(
                    "Potential IDOR or horizontal authorization bypass",
                    "high",
                    "probable",
                    endpoint["url"],
                    endpoint.get("endpoint_id"),
                    {
                        "check": "horizontal_authz_compare",
                        "method": endpoint.get("method", "GET"),
                        "profiles": [first.profile, other.profile],
                        "roles": profile_roles,
                        "responses": {
                            first.profile: first.signature,
                            other.profile: other.signature,
                        },
                    },
                )
            )
        if is_privileged_path(endpoint["url"]) and same_access:
            findings.append(
                finding(
                    "Potential vertical authorization bypass",
                    "high",
                    "probable",
                    endpoint["url"],
                    endpoint.get("endpoint_id"),
                    {
                        "check": "vertical_authz_compare",
                        "method": endpoint.get("method", "GET"),
                        "profiles": [first.profile, other.profile],
                        "roles": profile_roles,
                        "responses": {
                            first.profile: first.signature,
                            other.profile: other.signature,
                        },
                    },
                )
            )
        if status_differs:
            continue
    return findings


def check_sensitive_leakage(
    endpoint: dict[str, Any],
    responses: list[ReplayResponse],
    unauth_response: ReplayResponse,
) -> list[dict[str, Any]]:
    findings = []
    candidates = [unauth_response, *responses]
    for response in candidates:
        matched = matched_sensitive_patterns(response.body)
        if not matched:
            continue
        severity = "high" if response.profile == "unauthenticated" else "medium"
        findings.append(
            finding(
                "Potential sensitive information disclosure",
                severity,
                "probable",
                endpoint["url"],
                endpoint.get("endpoint_id"),
                {
                    "check": "sensitive_information_disclosure",
                    "method": endpoint.get("method", "GET"),
                    "profile": response.profile,
                    "status_code": response.status_code,
                    "patterns": matched,
                    "body_length": len(response.body),
                },
            )
        )
    return findings


def run_parameter_mutations(
    endpoint: dict[str, Any],
    profile: AuthProfile,
    timeout_seconds: int,
    max_mutations: int,
    token_cache: dict[str, str],
) -> list[dict[str, Any]]:
    url = str(endpoint["url"])
    parsed = urlparse(url)
    query = parse_qsl(parsed.query, keep_blank_values=True)
    findings = []
    original_prepared = prepare_replay_request(endpoint, profile.headers, token_cache)
    original = replay_request(
        original_prepared["url"],
        original_prepared["method"],
        profile.name,
        original_prepared["headers"],
        timeout_seconds,
        original_prepared["body"],
    )
    update_token_cache(token_cache, original)
    mutation_count = 0
    for name, value in query:
        parameter_type = infer_parameter_type(name)
        if parameter_type in ID_PARAMETER_TYPES:
            for mutated_value in mutation_values(value):
                if mutation_count >= max_mutations:
                    break
                mutated_url = mutate_query_value(parsed, query, name, mutated_value)
                mutated_endpoint = {**endpoint, "url": mutated_url}
                prepared = prepare_replay_request(mutated_endpoint, profile.headers, token_cache)
                mutated = replay_request(
                    prepared["url"],
                    prepared["method"],
                    profile.name,
                    prepared["headers"],
                    timeout_seconds,
                    prepared["body"],
                )
                mutation_count += 1
                if mutated.status_code in range(200, 300) and not same_body(original, mutated):
                    findings.append(
                        finding(
                            "Potential IDOR through parameter mutation",
                            "high",
                            "probable",
                            mutated_url,
                            endpoint.get("endpoint_id"),
                            {
                                "check": "idor_parameter_mutation",
                                "profile": profile.name,
                                "parameter": name,
                                "original": original.signature,
                                "mutated": mutated.signature,
                            },
                        )
                    )
        if mutation_count >= max_mutations:
            break
    findings.extend(
        run_body_id_mutations(endpoint, profile, original, timeout_seconds, max_mutations - mutation_count, token_cache)
    )
    findings.extend(run_mass_assignment_probe(endpoint, profile, original, timeout_seconds, max_mutations, token_cache))
    return findings


def run_body_id_mutations(
    endpoint: dict[str, Any],
    profile: AuthProfile,
    original: ReplayResponse,
    timeout_seconds: int,
    max_mutations: int,
    token_cache: dict[str, str],
) -> list[dict[str, Any]]:
    if max_mutations <= 0:
        return []
    body = str(endpoint.get("body") or "")
    pairs = parse_qsl(body, keep_blank_values=True)
    if not pairs or "=" not in body:
        return []
    findings = []
    mutation_count = 0
    for name, value in pairs:
        if infer_parameter_type(name) not in ID_PARAMETER_TYPES:
            continue
        for mutated_value in mutation_values(value):
            if mutation_count >= max_mutations:
                return findings
            mutated_body = urlencode(
                [(key, mutated_value if key == name else item_value) for key, item_value in pairs]
            )
            mutated_endpoint = {**endpoint, "body": mutated_body}
            prepared = prepare_replay_request(mutated_endpoint, profile.headers, token_cache)
            mutated = replay_request(
                prepared["url"],
                prepared["method"],
                profile.name,
                prepared["headers"],
                timeout_seconds,
                prepared["body"],
            )
            mutation_count += 1
            if mutated.status_code in range(200, 300) and not same_body(original, mutated):
                findings.append(
                    finding(
                        "Potential IDOR through body parameter mutation",
                        "high",
                        "probable",
                        endpoint["url"],
                        endpoint.get("endpoint_id"),
                        {
                            "check": "idor_body_parameter_mutation",
                            "profile": profile.name,
                            "parameter": name,
                            "original": original.signature,
                            "mutated": mutated.signature,
                        },
                    )
                )
                return findings
    return findings


def run_mass_assignment_probe(
    endpoint: dict[str, Any],
    profile: AuthProfile,
    original: ReplayResponse,
    timeout_seconds: int,
    max_mutations: int,
    token_cache: dict[str, str],
) -> list[dict[str, Any]]:
    parsed = urlparse(str(endpoint["url"]))
    query = parse_qsl(parsed.query, keep_blank_values=True)
    findings = []
    body = str(endpoint.get("body") or "")
    body_pairs = parse_qsl(body, keep_blank_values=True) if body else []
    json_body = load_json_object(body)
    for name, value in MASS_ASSIGNMENT_PROBES[:max_mutations]:
        mutated_endpoint = dict(endpoint)
        if any(existing == name for existing, _ in query):
            continue
        if body_pairs and "=" in body:
            if any(existing == name for existing, _ in body_pairs):
                continue
            mutated_endpoint["body"] = urlencode([*body_pairs, (name, value)])
            mutated_url = str(endpoint["url"])
        elif json_body is not None:
            if name in json_body:
                continue
            mutated_json = dict(json_body)
            mutated_json[name] = coerce_probe_value(value)
            mutated_endpoint["body"] = json.dumps(mutated_json, ensure_ascii=False, separators=(",", ":"))
            mutated_endpoint["headers"] = {
                **(endpoint.get("headers") if isinstance(endpoint.get("headers"), dict) else {}),
                "Content-Type": "application/json",
            }
            mutated_url = str(endpoint["url"])
        else:
            mutated_url = urlunparse(parsed._replace(query=urlencode([*query, (name, value)])))
            mutated_endpoint["url"] = mutated_url
        prepared = prepare_replay_request(mutated_endpoint, profile.headers, token_cache)
        mutated = replay_request(
            prepared["url"],
            prepared["method"],
            profile.name,
            prepared["headers"],
            timeout_seconds,
            prepared["body"],
        )
        if mutated.status_code in range(200, 300) and not same_body(original, mutated):
            findings.append(
                finding(
                    "Potential mass assignment parameter accepted",
                    "medium",
                    "probable",
                    mutated_url,
                    endpoint.get("endpoint_id"),
                    {
                        "check": "mass_assignment_probe",
                        "profile": profile.name,
                        "added_parameter": name,
                        "original": original.signature,
                        "mutated": mutated.signature,
                    },
                )
            )
            break
    return findings


def load_json_object(body: str) -> dict[str, Any] | None:
    if not body:
        return None
    try:
        loaded = json.loads(body)
    except json.JSONDecodeError:
        return None
    return loaded if isinstance(loaded, dict) else None


def coerce_probe_value(value: str) -> Any:
    if value.lower() == "true":
        return True
    if value.lower() == "false":
        return False
    if value.isdigit():
        return int(value)
    return value


def mutation_values(value: str) -> list[str]:
    if value.isdigit():
        numeric = int(value)
        values = [str(max(0, numeric - 1)), str(numeric + 1), "0"]
        return [item for item in values if item != value]
    return ["1", "0", "test"]


def mutate_query_value(
    parsed: Any,
    query: list[tuple[str, str]],
    name: str,
    value: str,
) -> str:
    mutated_query = [(key, value if key == name else item_value) for key, item_value in query]
    return urlunparse(parsed._replace(query=urlencode(mutated_query)))


def finding(
    title: str,
    severity: str,
    status: str,
    url: str,
    endpoint_id: Any,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    result = {
        "title": title,
        "severity": severity,
        "confidence": status,
        "status": status,
        "url": url,
        "evidence": evidence,
    }
    if endpoint_id is not None:
        result["endpoint_id"] = endpoint_id
    return result


def both_success(left: ReplayResponse, right: ReplayResponse) -> bool:
    return left.status_code in range(200, 300) and right.status_code in range(200, 300)


def same_body(left: ReplayResponse, right: ReplayResponse) -> bool:
    return left.body_hash == right.body_hash


def has_id_parameter(url: str) -> bool:
    parsed = urlparse(url)
    return any(infer_parameter_type(name) in ID_PARAMETER_TYPES for name, _ in parse_qsl(parsed.query))


def is_privileged_path(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(token in path for token in PRIVILEGED_PATH_TOKENS)


def looks_like_api(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(token in path for token in ("/api/", "/v1/", "/v2/", "/graphql"))


def body_has_sensitive_data(body: str) -> bool:
    return bool(matched_sensitive_patterns(body))


def matched_sensitive_patterns(body: str) -> list[str]:
    return [pattern.pattern for pattern in SENSITIVE_BODY_PATTERNS if pattern.search(body[:20000])]
