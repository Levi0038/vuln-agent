from __future__ import annotations

from typing import Any


def build_research_context(
    safe_context: dict[str, Any],
    intent_hints: dict[str, Any],
    action_trace: list[dict[str, Any]] | None = None,
    last_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """构建贯穿全流程的研究状态，供 LLM 做假设驱动规划。"""

    action_trace = action_trace or []
    last_result = last_result if isinstance(last_result, dict) else {}
    counts = safe_context.get("counts") if isinstance(safe_context.get("counts"), dict) else {}
    surface = safe_context.get("attack_surface_hints") if isinstance(safe_context.get("attack_surface_hints"), dict) else {}
    findings = safe_context.get("finding_summaries") if isinstance(safe_context.get("finding_summaries"), list) else []
    feature_map = safe_context.get("feature_map") if isinstance(safe_context.get("feature_map"), list) else []
    endpoints = [item for item in surface.get("recent_endpoints", []) if isinstance(item, dict)]
    parameters = [item for item in surface.get("parameters", []) if isinstance(item, dict)]
    tool_results = safe_context.get("recent_tool_results") if isinstance(safe_context.get("recent_tool_results"), list) else []

    focus = infer_focus(intent_hints, findings, parameters, endpoints, feature_map, last_result)
    feature_hypotheses = build_feature_hypotheses(feature_map, focus, intent_hints)
    hypotheses = build_hypotheses(
        counts=counts,
        focus=focus,
        feature_hypotheses=feature_hypotheses,
        findings=findings,
        endpoints=endpoints,
        parameters=parameters,
        tool_results=tool_results,
        last_result=last_result,
        intent_hints=intent_hints,
    )
    completed = summarize_completed_experiments(action_trace, tool_results, last_result)
    blocked = infer_blockers(tool_results, last_result, hypotheses)
    continuation = judge_continuation(hypotheses, completed, blocked, counts, action_trace)
    return {
        "mode": "research_loop",
        "loop": "提出假设 -> 设计小实验 -> 调用工具 -> 记录证据 -> 反思调整",
        "focus": focus,
        "feature_map": feature_map[:12],
        "feature_hypotheses": feature_hypotheses[:12],
        "hypotheses": hypotheses[:12],
        "open_hypothesis_count": len([item for item in hypotheses if item.get("status") == "open"]),
        "completed_experiments": completed[:12],
        "blocked_by": blocked,
        "continuation": continuation,
        "planning_rules": [
            "优先验证最高价值 open 假设，而不是机械执行固定流程。",
            "漏洞验证必须绑定 feature_id、finding_id 或明确攻击面缺口。",
            "参数必须来自 crawl、JS、表单、OpenAPI、抓包或上一轮 finding，不要凭空拼到首页。",
            "每次 run_tool 应对应一个明确假设或攻击面缺口。",
            "工具结果出现异常、差异、反射、过滤或 5xx 时，应围绕该证据继续收窄实验。",
            "连续重复同一工具且无新证据时，应 reflect、换实验或阶段性汇报。",
            "缺少认证上下文、候选资产未确认或安全边界不清时，应 ask_user。",
        ],
    }


def infer_focus(
    intent_hints: dict[str, Any],
    findings: list[Any],
    parameters: list[dict[str, Any]],
    endpoints: list[dict[str, Any]],
    feature_map: list[Any],
    last_result: dict[str, Any],
) -> list[str]:
    focus: list[str] = []
    requested_focus = intent_hints.get("requested_focus")
    if isinstance(requested_focus, list):
        for item in requested_focus:
            focus.append(normalize_focus(str(item)))
    elif isinstance(requested_focus, tuple):
        for item in requested_focus:
            focus.append(normalize_focus(str(item)))
    raw_hint = " ".join(str(value).lower() for value in intent_hints.values())
    if intent_hints.get("wants_asset_discovery") or "asset_discovery" in raw_hint:
        focus.append("asset_discovery")
    if any(token in raw_hint for token in ("xss", "反射", "跨站")):
        focus.append("xss")
    if any(token in raw_hint for token in ("sqli", "sql", "注入")):
        focus.append("sqli")
    if any(token in raw_hint for token in ("ssrf", "callback", "webhook")):
        focus.append("ssrf")
    if any(token in raw_hint for token in ("idor", "越权", "权限", "业务")):
        focus.append("authorization_logic")
    if any(token in raw_hint for token in ("ssti", "模板")):
        focus.append("ssti")
    for feature in feature_map:
        if not isinstance(feature, dict):
            continue
        category = str(feature.get("category") or "")
        if category == "account":
            focus.append("authorization_logic")
        elif category == "file_transfer":
            focus.append("upload")
        elif category == "api":
            focus.append("authorization_logic")
        elif category == "search":
            focus.append("xss")
        elif category == "admin":
            focus.append("authorization_logic")

    text = " ".join(
        [
            *(str(item.get("title") or "") for item in findings if isinstance(item, dict)),
            *(str(item.get("name") or "") for item in parameters),
            *(str(item.get("url") or "") for item in endpoints),
            str(last_result),
        ]
    ).lower()
    inferred = [
        ("xss", ("xss", "reflect", "locale", "state", "redirect", "return", "next")),
        ("sqli", ("sql", "query", "search", "id=", "uid", "order")),
        ("ssrf", ("ssrf", "url", "callback", "webhook", "avatar", "import")),
        ("authorization_logic", ("api/", "admin", "user_id", "account", "student", "teacher")),
        ("upload", ("upload", "file", "avatar", "attachment")),
        ("graphql", ("graphql",)),
        ("cors", ("cors", "access-control")),
        ("ssti", ("template", "thymeleaf", "freemarker", "velocity", "500")),
    ]
    for name, tokens in inferred:
        if name not in focus and any(token in text for token in tokens):
            focus.append(name)
    if not focus:
        focus.append("attack_surface")
    return dedupe_focus(focus)[:6]


def normalize_focus(value: str) -> str:
    lowered = value.lower().strip()
    if lowered in {"mass_assignment", "idor"}:
        return lowered
    if lowered in {"authorization", "authz", "authorization_logic"}:
        return "authorization_logic"
    return lowered


def dedupe_focus(values: list[str]) -> list[str]:
    result = []
    seen = set()
    for value in values:
        normalized = normalize_focus(value)
        if normalized in seen:
            continue
        seen.add(normalized)
        result.append(normalized)
    return result


def build_hypotheses(
    *,
    counts: dict[str, Any],
    focus: list[str],
    feature_hypotheses: list[dict[str, Any]],
    findings: list[Any],
    endpoints: list[dict[str, Any]],
    parameters: list[dict[str, Any]],
    tool_results: list[Any],
    last_result: dict[str, Any],
    intent_hints: dict[str, Any],
) -> list[dict[str, Any]]:
    hypotheses: list[dict[str, Any]] = []
    requested_focus = normalize_requested_focus(intent_hints.get("requested_focus"))
    brute_force_requested = bool(intent_hints.get("brute_force_requested")) or "brute_force" in requested_focus
    if intent_hints.get("wants_asset_discovery") or "asset_discovery" in requested_focus:
        hypotheses.append(
            hypothesis(
                "asset-expansion-requested",
                "用户要求查找相关资产",
                "用户当前问题指向相关资产、子域名或资产面扩展，应优先调用 asset_discovery 聚合 OneForAll、证书透明度、反向 DNS 和测绘平台来源。",
                ["asset_discovery"],
                "high",
                {"requested_by_user": True},
            )
        )
    if brute_force_requested:
        brute_force_ready = brute_force_parameters_ready(intent_hints)
        hypotheses.append(
            hypothesis(
                "brute-force-parameter-gate",
                "用户要求弱口令爆破",
                (
                    "弱口令爆破属于高影响主动测试。即使已有授权，也必须先确认登录入口或登录入口发现许可、"
                    "用户名列表、密码字典或内置字典许可，以及低速率/锁定风险约束。"
                ),
                ["ask_user"] if not brute_force_ready else ["import_traffic", "business_logic"],
                "high",
                {
                    "requested_by_user": True,
                    "ready_for_execution": brute_force_ready,
                    "missing": missing_brute_force_parameters(intent_hints),
                },
            )
        )
    if "graphql" in focus:
        requested = "graphql" in requested_focus
        hypotheses.append(
            hypothesis(
                "graphql-introspection-authz",
                "用户要求验证 GraphQL introspection" if requested else "GraphQL 入口可能暴露 introspection 或权限问题",
                (
                    "用户明确指定 GraphQL introspection，应优先确认 /graphql 或已发现 GraphQL 端点是否允许非破坏性内省查询。"
                    if requested
                    else "从端点、脚本或 API 线索推断存在 GraphQL 攻击面，应先确认真实 endpoint，再做非破坏性 introspection/权限检查。"
                ),
                ["advanced_vuln_scan", "llm_payload_probe"],
                "high" if requested else "medium",
                {"requested_by_user": requested},
            )
        )
    if "mass_assignment" in focus:
        requested = "mass_assignment" in requested_focus
        hypotheses.append(
            hypothesis(
                "mass-assignment-followup",
                "用户要求验证 Mass Assignment" if requested else "API 或身份入口可能存在 Mass Assignment",
                (
                    "用户明确指定 Mass Assignment。若已有可重放请求或认证上下文，应进行参数增量差异测试；否则先请求 Burp/HAR/Cookie。"
                    if requested
                    else "从 API 或身份相关端点推断可能存在批量赋值风险；需要认证请求或抓包后才能可靠验证。"
                ),
                ["business_logic", "import_traffic", "advanced_vuln_scan"],
                "high",
                {"requested_by_user": requested},
            )
        )
    if "idor" in focus or "authorization_logic" in focus:
        requested = bool({"idor", "authorization_logic"} & requested_focus)
        hypotheses.append(
            hypothesis(
                "unauthorized-idor-followup",
                "用户要求验证未授权访问/越权" if requested else "API 或身份入口可能存在未授权或越权问题",
                (
                    "用户明确指定未授权访问或权限类检测，应优先对已发现 API 做公开访问基线，并在需要时请求认证流量进行差异重放。"
                    if requested
                    else "从 API、身份、账号或业务端点推断存在权限风险；公开接口可先做低风险基线，深度 IDOR 需要认证上下文。"
                ),
                ["advanced_vuln_scan", "business_logic", "import_traffic"],
                "high",
                {"requested_by_user": requested},
            )
        )
    hypotheses.extend(feature_hypotheses)
    if int(counts.get("endpoints", 0) or 0) == 0:
        hypotheses.append(
            hypothesis(
                "surface-baseline",
                "攻击面尚未建立",
                "当前没有 endpoint，无法进行有效漏洞验证。",
                ["web_probe", "site_crawl", "playwright_crawl"],
                "high",
            )
        )
    if int(counts.get("assets", 0) or 0) <= 2 and intent_hints.get("wants_vulnerability_hunt"):
        hypotheses.append(
            hypothesis(
                "asset-expansion",
                "相关资产可能尚未发现",
                "资产面较窄，可能漏掉子域名、证书透明度或测绘平台关联资产。",
                ["asset_discovery"],
                "medium",
            )
        )

    for finding in findings[:8]:
        if not isinstance(finding, dict):
            continue
        title = str(finding.get("title") or "已有 finding")
        url = str(finding.get("url") or "")
        hypotheses.append(
            hypothesis(
                f"finding-{finding.get('id')}",
                f"复核 finding：{title}",
                f"已有 finding 需要通过最小化请求验证稳定性和误报风险。目标：{url or '相关端点'}",
                ["llm_payload_probe", "reflect"],
                "high",
                {"finding_id": finding.get("id"), "url": url},
            )
        )

    parameter_names = {str(item.get("name") or "").lower() for item in parameters}
    endpoint_urls = [str(item.get("url") or "") for item in endpoints]
    if "xss" in focus or parameter_names & {"q", "query", "search", "keyword", "locale", "state", "next", "return", "redirect", "url"}:
        hypotheses.append(
            hypothesis(
                "reflection-context",
                "参数可能存在反射或输出上下文差异",
                "需要摸排字符过滤、反射位置、编码方式和上下文，再决定是否存在 XSS/重定向风险。",
                ["llm_payload_probe", "site_crawl"],
                "high",
                {"candidate_parameters": sorted(parameter_names)[:12]},
            )
        )
    if "ssti" in focus or has_recent_5xx_or_difference(last_result):
        hypotheses.append(
            hypothesis(
                "server-side-template-or-filter-error",
                "异常响应可能暴露过滤、模板或服务端解析边界",
                "payload 导致 5xx、连接重置或正文差异时，应继续用低风险 marker 收窄触发字符和上下文。",
                ["llm_payload_probe", "web_probe"],
                "high",
            )
        )
    if "authorization_logic" in focus or "idor" in focus or "mass_assignment" in focus or any("/api/" in url.lower() for url in endpoint_urls):
        hypotheses.append(
            hypothesis(
                "authz-business-logic",
                "API 或身份入口可能存在未授权、IDOR 或 Mass Assignment",
                "需要认证上下文或导入抓包后进行差异重放；公开接口可先做低风险未授权检查。",
                ["business_logic", "import_traffic", "advanced_vuln_scan"],
                "high",
            )
        )
    if "upload" in focus:
        hypotheses.append(
            hypothesis(
                "upload-surface",
                "上传入口可能存在后缀、Content-Type 或路径回显问题",
                "需要先确认上传接口、表单参数和响应回显，再做低风险验证。",
                ["advanced_vuln_scan", "site_crawl"],
                "medium",
            )
        )
    if "graphql" in focus and not any(item.get("id") == "graphql-introspection-authz" for item in hypotheses):
        hypotheses.append(
            hypothesis(
                "graphql-introspection-authz",
                "GraphQL 入口可能暴露 introspection 或权限问题",
                "需要确认 GraphQL endpoint 并做非破坏性 introspection/权限检查。",
                ["advanced_vuln_scan", "llm_payload_probe"],
                "medium",
            )
        )
    if any(isinstance(item, dict) and item.get("status") not in {None, "ok"} for item in tool_results[:4]):
        hypotheses.append(
            hypothesis(
                "tool-failure-adjustment",
                "最近工具失败需要调整策略",
                "失败可能来自超时、连接重置、外部工具不可用或目标防护，应降级为更小实验或记录限制。",
                ["reflect", "web_probe", "llm_payload_probe"],
                "medium",
            )
        )
    if not hypotheses:
        hypotheses.append(
            hypothesis(
                "next-best-evidence",
                "需要继续寻找更有价值的证据",
                "当前证据不足以形成结论，应选择能带来最大信息增量的细粒度工具。",
                ["site_crawl", "safe_scan", "advanced_vuln_scan"],
                "medium",
            )
        )
    return mark_repeated_hypotheses(hypotheses)


def build_feature_hypotheses(
    feature_map: list[Any],
    focus: list[str],
    intent_hints: dict[str, Any],
) -> list[dict[str, Any]]:
    hypotheses: list[dict[str, Any]] = []
    requested_focus = normalize_requested_focus(intent_hints.get("requested_focus"))
    for feature in feature_map[:10]:
        if not isinstance(feature, dict):
            continue
        category = str(feature.get("category") or "unknown")
        feature_id = str(feature.get("feature_id") or "")
        name = str(feature.get("name") or "未知功能")
        endpoints = feature.get("endpoints") if isinstance(feature.get("endpoints"), list) else []
        parameters = feature.get("parameters") if isinstance(feature.get("parameters"), list) else []
        evidence = {
            "feature_id": feature_id,
            "feature_name": name,
            "category": category,
            "endpoints": endpoints[:5],
            "parameters": parameters[:12],
            "auth_required_guess": bool(feature.get("auth_required_guess")),
            "state_changing_guess": bool(feature.get("state_changing_guess")),
            "evidence_basis": feature.get("evidence", [])[:6],
        }
        if category in {"account", "admin"}:
            hypotheses.append(
                hypothesis(
                    f"{feature_id}-authz",
                    f"功能点「{name}」可能存在认证或越权边界问题",
                    "该功能点具有身份、用户中心或管理语义，应优先做认证态/去认证态差异、公开访问基线和必要的认证流量重放。",
                    ["business_logic", "advanced_vuln_scan", "import_traffic"],
                    "high",
                    evidence,
                )
            )
        elif category == "api":
            hypotheses.append(
                hypothesis(
                    f"{feature_id}-api-authz",
                    f"功能点「{name}」可能存在 API 未授权或参数边界问题",
                    "该功能点来自接口服务，应围绕真实 endpoint 做未授权、IDOR、GraphQL/OpenAPI 或 Mass Assignment 的低风险实验。",
                    ["advanced_vuln_scan", "business_logic", "llm_payload_probe"],
                    "high" if "authorization_logic" in focus else "medium",
                    evidence,
                )
            )
        elif category == "file_transfer":
            hypotheses.append(
                hypothesis(
                    f"{feature_id}-file-boundary",
                    f"功能点「{name}」可能存在上传/下载权限或文件类型边界问题",
                    "文件传输功能应先确认接口、参数和响应回显，再做低风险后缀、Content-Type、文件 ID/path 和访问权限验证。",
                    ["advanced_vuln_scan", "business_logic", "site_crawl"],
                    "high" if {"upload", "authorization_logic"} & set(focus) else "medium",
                    evidence,
                )
            )
        elif category in {"search", "form"}:
            hypotheses.append(
                hypothesis(
                    f"{feature_id}-input-reflection",
                    f"功能点「{name}」可能存在输入反射、过滤或重定向边界",
                    "该功能点接受用户输入，应只使用已发现参数做低风险 marker probe，观察反射、编码、状态码和响应长度差异。",
                    ["llm_payload_probe", "site_crawl"],
                    "high" if {"xss", "sqli", "ssrf"} & set(focus) else "medium",
                    evidence,
                )
            )
        elif category == "commerce":
            hypotheses.append(
                hypothesis(
                    f"{feature_id}-business-logic",
                    f"功能点「{name}」可能存在订单/交易业务逻辑边界",
                    "交易功能需要基于真实请求比较认证态、参数影响和状态变化；缺少抓包时应请求 HAR/Burp，而不是构造无依据参数。",
                    ["import_traffic", "business_logic", "advanced_vuln_scan"],
                    "medium",
                    evidence,
                )
            )
        elif category == "auth":
            hypotheses.append(
                hypothesis(
                    f"{feature_id}-auth-flow",
                    f"功能点「{name}」需要先理解登录/注册流程",
                    "认证入口是后续越权和业务逻辑验证的前置证据，应先确认表单、跳转、Token、验证码和可重放请求。",
                    ["site_crawl", "playwright_crawl", "import_traffic"],
                    "medium",
                    evidence,
                )
            )
        elif "asset_discovery" not in requested_focus and endpoints:
            hypotheses.append(
                hypothesis(
                    f"{feature_id}-understand-feature",
                    f"功能点「{name}」需要补充语义证据",
                    "该功能点已有 endpoint 但语义不足，应先继续爬取或反思，避免直接套用漏洞模板。",
                    ["site_crawl", "reflect"],
                    "low",
                    evidence,
                )
            )
    return mark_repeated_hypotheses(hypotheses)


def hypothesis(
    identifier: str,
    title: str,
    rationale: str,
    suggested_tools: list[str],
    priority: str,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "id": identifier,
        "title": title,
        "rationale": rationale,
        "suggested_tools": suggested_tools,
        "priority": priority,
        "status": "open",
        "evidence": evidence or {},
    }


def normalize_requested_focus(value: Any) -> set[str]:
    if not isinstance(value, (list, tuple, set)):
        return set()
    return {normalize_focus(str(item)) for item in value}


def brute_force_parameters_ready(intent_hints: dict[str, Any]) -> bool:
    has_login_scope = bool(intent_hints.get("brute_force_allows_login_discovery")) or bool(
        intent_hints.get("brute_force_login_endpoint")
    )
    has_dictionary = bool(intent_hints.get("brute_force_has_credentials")) or bool(
        intent_hints.get("brute_force_allows_builtin_wordlist")
    )
    return bool(
        intent_hints.get("brute_force_authorized")
        and has_login_scope
        and has_dictionary
        and intent_hints.get("brute_force_rate_confirmed")
    )


def missing_brute_force_parameters(intent_hints: dict[str, Any]) -> list[str]:
    missing = []
    if not intent_hints.get("brute_force_authorized"):
        missing.append("弱口令爆破授权")
    if not (intent_hints.get("brute_force_allows_login_discovery") or intent_hints.get("brute_force_login_endpoint")):
        missing.append("登录入口或允许自动发现登录入口")
    if not (intent_hints.get("brute_force_has_credentials") or intent_hints.get("brute_force_allows_builtin_wordlist")):
        missing.append("用户名/密码列表或允许使用内置弱口令字典")
    if not intent_hints.get("brute_force_rate_confirmed"):
        missing.append("低速率和账号锁定风险约束")
    return missing


def mark_repeated_hypotheses(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen = set()
    unique = []
    for item in items:
        key = item["id"]
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    priority_order = {"high": 0, "medium": 1, "low": 2}
    return sorted(unique, key=lambda item: priority_order.get(str(item.get("priority")), 3))


def summarize_completed_experiments(
    action_trace: list[dict[str, Any]],
    tool_results: list[Any],
    last_result: dict[str, Any],
) -> list[dict[str, Any]]:
    experiments = []
    for item in action_trace[-10:]:
        if not isinstance(item.get("parameters"), dict):
            continue
        tool = item["parameters"].get("tool_name")
        if tool:
            experiments.append({"tool": tool, "reasoning": item.get("reasoning"), "source": "action_trace"})
    for item in tool_results[:8]:
        if isinstance(item, dict):
            experiments.append(
                {
                    "tool": item.get("tool"),
                    "status": item.get("status"),
                    "message": item.get("message"),
                    "source": "tool_runs",
                }
            )
    if last_result:
        experiments.append(
            {
                "tool": last_result.get("tool"),
                "status": last_result.get("status"),
                "counts": last_result.get("counts"),
                "source": "last_result",
            }
        )
    return experiments


def infer_blockers(
    tool_results: list[Any],
    last_result: dict[str, Any],
    hypotheses: list[dict[str, Any]],
) -> list[str]:
    blockers: list[str] = []
    text = " ".join(
        str(item.get("message") or item.get("error_type") or "")
        for item in tool_results
        if isinstance(item, dict)
    ).lower()
    text += " " + str(last_result.get("message") or "").lower()
    if "timeout" in text or "超时" in text:
        blockers.append("存在超时，下一轮应缩小目标、减少 payload 数量或换更轻量工具。")
    if "reset" in text or "连接被远端重置" in text:
        blockers.append("目标连接重置，可能存在防护或网络不稳定，应降低请求强度并记录限制。")
    if any(item.get("id") == "authz-business-logic" for item in hypotheses):
        blockers.append("权限类验证通常需要 Cookie、HAR、Burp 流量或两个测试账号。")
    return blockers


def judge_continuation(
    hypotheses: list[dict[str, Any]],
    completed: list[dict[str, Any]],
    blocked: list[str],
    counts: dict[str, Any],
    action_trace: list[dict[str, Any]],
) -> dict[str, Any]:
    open_high = [item for item in hypotheses if item.get("status") == "open" and item.get("priority") == "high"]
    recent_tools = [
        str(item.get("parameters", {}).get("tool_name") or "")
        for item in action_trace[-5:]
        if isinstance(item.get("parameters"), dict)
    ]
    repeated_tool = len(recent_tools) >= 3 and len(set(recent_tools)) == 1
    if repeated_tool:
        return {
            "should_continue": False,
            "reason": "最近连续重复同一工具，继续执行前需要反思或改变实验设计。",
            "next_best_action": "reflect",
        }
    if blocked and not open_high:
        return {
            "should_continue": False,
            "reason": "当前主要方向受阻且缺少高价值开放假设，应阶段性汇报或请求用户补充上下文。",
            "next_best_action": "ask_user_or_report",
        }
    if open_high:
        return {
            "should_continue": True,
            "reason": f"仍有 {len(open_high)} 个高价值开放假设未验证。",
            "next_best_action": "targeted_experiment",
        }
    if int(counts.get("endpoints", 0) or 0) == 0:
        return {
            "should_continue": True,
            "reason": "攻击面尚未建立。",
            "next_best_action": "surface_discovery",
        }
    return {
        "should_continue": bool(hypotheses),
        "reason": "仍有可验证方向，但优先级不高；可由 LLM 判断继续或阶段性总结。",
        "next_best_action": "reflect_or_report",
    }


def has_recent_5xx_or_difference(last_result: dict[str, Any]) -> bool:
    results = last_result.get("payload_probe_results")
    if not isinstance(results, list):
        return False
    for item in results:
        if not isinstance(item, dict):
            continue
        status = item.get("test_status")
        if isinstance(status, int) and status >= 500:
            return True
        if item.get("status_changed") or abs(int(item.get("body_length_delta") or 0)) > 100:
            return True
    errors = last_result.get("payload_probe_errors")
    return isinstance(errors, list) and bool(errors)
