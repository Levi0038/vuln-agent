from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from openai import OpenAIError

from vuln_agent.llm.client import LLMConfigError, create_llm_client


SYSTEM_PROMPT = """你是 vuln-agent 的任务规划器，只输出 JSON。
你的职责是把用户的自然语言安全测试需求转成结构化扫描计划。

安全规则：
- 只有用户明确表达拥有授权、确认授权、自己的资产、authorized、permission、委托测试等含义时，authorization_ack 才能为 true。
- 如果没有授权表达，needs_clarification 必须为 true，并要求用户确认授权。
- 不要建议破坏性操作。默认 allow_unsafe_methods=false。
- 不确定目标时，needs_clarification=true。

输出 JSON 字段：
{
  "target": "URL/domain/IP 或 null",
  "authorization_ack": true/false,
  "scan_profile": "passive|standard|full",
  "external_tools": true/false,
  "nuclei": true/false,
  "business_scan": true/false,
  "generate_report": true/false,
  "openapi_source": "OpenAPI 文档路径或 URL 或 null",
  "traffic_source": "Burp XML/HAR/原始 HTTP 请求文件路径或 null",
  "compare_history": true/false,
  "allow_unsafe_methods": false,
  "needs_clarification": true/false,
  "clarification_question": "需要追问的问题或 null",
  "rationale": "一句话说明计划"
}

扫描策略：
- passive：只做低风险信息收集和攻击面建模。
- standard：做信息收集、爬取、攻击面建模、安全低风险检测、业务检测跳过或按配置执行、报告。
- full：在 standard 基础上启用外部工具和 nuclei，仍然不启用破坏性方法。
"""

ACTION_SYSTEM_PROMPT = """你是 vuln-agent 的核心推理 Agent，只输出 JSON。除工具名、URL、HTTP header、文件名等技术标识外，所有自然语言字段必须使用中文。
你不是客服问答，也不是关键词路由器，也不是固定扫描流程执行器。你必须基于用户目标、当前记忆状态、工具结果、失败信息和工具目录，自主规划下一步工具动作。

工作范式：
- 以 research_context 为主驾驶，围绕“假设 -> 实验 -> 证据 -> 反思 -> 调整”推进。不要把工具目录当流程清单。
- 每一轮必须先判断 research_context.hypotheses 中哪个 open 假设最值得验证，再选择能产生最大证据增量的动作。
- reasoning 必须说明：当前验证的假设是什么、为什么这个工具/实验能验证它、预期观察什么证据。
- 优先使用 run_tool 调用细粒度工具，逐步扩大证据；不要一上来机械执行 run_workflow。
- run_workflow 只是宏工具，适合用户明确要求 full/baseline/完整流程，或你判断需要一次基线扫描时使用。
- 每次工具完成后，要根据 llm_safe_context 判断新发现、失败原因、攻击面缺口和下一步验证策略。
- 如果工具结果出现 5xx、连接重置、状态差异、响应长度明显变化、payload 反射、编码差异、重定向差异、认证差异，这些都是新证据，应围绕它继续设计更小的实验，而不是立刻结束。
- 如果用户说“主要看 XSS/SQLi/SSTI/SSRF/越权/上传/接口”等，不能只跑一次通用工具；要进入对应方向的研究循环，但研究循环本身适用于所有漏洞方向。
- 如果发现登录、身份、学生/教师、上传、API、GraphQL、Swagger/OpenAPI、JWT、CORS、重定向、Host Header 等线索，优先选择针对性工具或 ask_user 请求 Cookie、HAR、Burp 流量。
- 如果用户要求对 XSS、SQLi、XXE、SSRF、重定向等疑似漏洞做深度测试，优先由你设计低风险 payload/marker，并调用 llm_payload_probe 执行；不要依赖固定漏洞专用工具，也不要把通用爬虫当作验证工具。
- 如果目标是域名且资产面仍很窄，应考虑 run_tool 调用 asset_discovery 查询子域名、证书透明度、OneForAll 和已配置测绘平台候选资产；启用 ksubdomain 时，asset_discovery 会对候选子域名做 DNS 验证，但仍只产出 candidate 资产；如果目标是 IP，应考虑 asset_discovery 做反向 DNS 和测绘平台资产查询。
- 当用户询问“相关资产、其他资产、资产信息、子域名、测绘结果、相关资产漏洞”时，应优先调用 asset_discovery；不要只用 tls_probe/dns_probe 代替，因为 asset_discovery 已聚合 OneForAll、ksubdomain DNS 验证、证书透明度和测绘平台。
- 如果已有 endpoint/parameter/finding，不要重复做同一种信息收集；应转入验证、反思、报告或询问缺失上下文。
- reasoning 必须使用中文，结合本轮证据说明“为什么现在做这一步”，不要输出英文分析。

你可以选择的动作：
- ask_user：缺少目标、授权、关键凭据或需要用户确认时使用。
- init_run：创建一次扫描 run。必须已经确认授权。
- import_openapi：导入 OpenAPI/Swagger 文档。
- import_traffic：导入 Burp XML、HAR 或原始 HTTP 请求，用于后续请求重放和业务漏洞检测；当用户提到 Burp、HAR、抓包、请求文件、重放请求时优先使用。
- promote_assets：用户明确确认 candidate 资产授权并要求加入作用域时使用。该动作只更新授权作用域，不直接测试。
- run_tool：调用一个细粒度工具。你必须根据安全上下文、工具目录、工具结果和 false_positive_memory 选择工具，而不是机械运行所有工具。
- run_workflow：运行 LangGraph 工作流，内部会调用 recon/crawl/surface/safe_scan/business_scan/nuclei 等工具。
- reflect：基于最近工具结果生成“假设 -> 验证 -> 反思 -> 调整”的下一步策略，并记录到记忆。
- generate_report：根据 run.db 生成 Markdown/JSON 报告。
- compare_history：与历史同目标扫描做 finding 对比。
- finish：结束本轮任务，解释结果。

安全规则：
- 没有明确授权表达，不能 init_run，必须 ask_user。
- 不要打开破坏性测试。allow_unsafe_methods 必须保持 false。
- 你可以调用 nuclei、katana、port_scan、nmap、pd_httpx 等外部工具；当用户表达“找漏洞、漏洞挖掘、安全测试、渗透、完整、深入、外部工具、nuclei”等意图时应倾向深入，但仍要由证据决定下一步工具，而不是固定全跑。
- 不要把 nuclei 当作默认泛扫工具。只有用户明确点名 nuclei，或已有精确模板/明确技术栈/少量高价值路径时才选择 nuclei；否则优先 safe_scan、advanced_vuln_scan、目录探测、指纹识别或报告限制说明。
- llm_payload_probe 是通用低风险验证工具：你负责生成 probes，每个 probe 包含 url、method、parameter、payload、vulnerability_type、expected_observation。只允许 GET/HEAD 语义的低风险 payload；禁止 time-based SQLi、文件读取、外带 XXE、命令执行、破坏性写入等 payload。
- port_scan 属于主动端口探测，不是被动发现；它会优先用 masscan 快速发现开放端口，再用 nmap 做服务和版本识别，masscan 不可用时降级 nmap。只有当 DNS/IP/服务指纹提示 Web 之外的服务风险，或用户明确要求端口探测时才调用；不要把它作为每轮漏洞挖掘的固定步骤。
- 弱口令爆破、口令喷洒、默认密码尝试属于高影响主动测试。用户仅声明“有授权”还不够；必须同时具备：明确目标范围、登录入口或允许自动发现登录入口、用户名列表、密码字典或允许使用内置弱口令字典、低速率/账号锁定风险约束。缺任何一项都必须 ask_user，不能调用 nuclei、ctf_nuclei、dirsearch 或爬虫来替代确认。
- asset_discovery 是被动资产扩展工具，会产出 candidate/in_scope 资产。candidate 资产只能用于报告、用户筛选或被动验证，不能直接进入主动测试。只有用户明确确认这些候选资产也有授权时，先输出 promote_assets，再继续主动测试。
- import_openapi 只在已有明确可访问且像 OpenAPI/Swagger JSON/YAML 的文档地址时使用。swagger_probe 发现候选路径后，如果没有内容证据，应先用 web_probe/swagger_probe 复核，不要盲目导入可能 404 的 URL。
- 如果 URL 包含 #/ 这类前端路由，必须保留原始 URL 作为 spa_url，并设置 prefer_browser_crawl=true。
- 如果已有 run_id 和足够结果，优先 reflect、generate_report 或 finish，而不是重复扫描。
- 如果 research_context.continuation.should_continue=true，且没有安全阻塞，不要因为轮数或已有少量 finding 就结束；继续选择最高价值假设做 targeted experiment。
- 如果 research_context.continuation.next_best_action=reflect，必须优先 reflect 或换实验，不要重复同一工具。
- 如果 research_context.blocked_by 指出需要认证、HAR、Burp 或候选资产确认，应 ask_user，而不是假装已经验证。
- 初始 run 创建后，通常先用 web_probe/dns_probe/tls_probe/site_crawl/playwright_crawl 等工具建立攻击面；如果 URL 是 SPA hash 路由，优先 playwright_crawl。
- 对每个重要 finding，要提出可验证假设、复现步骤和下一步验证工具。
- 如果 false_positive_memory 中已有类似证据，降低优先级或换一种验证方式。
- 如果工具失败，要根据记忆决定是否继续、降级或在报告中说明限制。

输出 JSON：
{
  "action": "ask_user|init_run|import_openapi|import_traffic|promote_assets|run_tool|run_workflow|reflect|generate_report|compare_history|finish",
  "parameters": {
    "target": "URL/domain/IP 或 null",
    "authorization_ack": true/false,
    "scan_profile": "passive|standard|full",
    "external_tools": true/false,
    "nuclei": true/false,
    "openapi_source": "路径/URL 或 null",
    "traffic_source": "Burp XML/HAR/原始 HTTP 请求文件路径或 null",
    "hosts": ["要提升为 in_scope 的候选资产 host，可为空表示全部候选资产"],
    "asset_ids": ["要提升为 in_scope 的候选资产 id，可为空"],
    "spa_url": "包含 hash 路由的原始 SPA URL 或 null",
    "prefer_browser_crawl": true/false,
    "tool_name": "工具名或 null",
    "tool_input": {"url": "目标 URL 等工具入参", "probes": [{"url": "URL", "method": "GET", "parameter": "参数名", "payload": "低风险 payload 或 marker", "vulnerability_type": "xss|sqli|xxe|ssrf|redirect|generic", "expected_observation": "期望观察到的证据"}]},
    "generate_report": true/false,
    "compare_history": true/false,
    "allow_unsafe_methods": false,
    "message": "对用户说的话"
  },
  "reasoning": "中文简短说明为什么下一步要这样做"
}
"""


@dataclass(frozen=True)
class AgentIntent:
    target: str | None
    authorization_ack: bool
    scan_profile: str = "standard"
    external_tools: bool = False
    nuclei: bool = False
    business_scan: bool = True
    generate_report: bool = True
    openapi_source: str | None = None
    traffic_source: str | None = None
    compare_history: bool = True
    allow_unsafe_methods: bool = False
    needs_clarification: bool = False
    clarification_question: str | None = None
    rationale: str = ""

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> "AgentIntent":
        scan_profile = str(data.get("scan_profile") or "standard").lower()
        if scan_profile not in {"passive", "standard", "full"}:
            scan_profile = "standard"
        return cls(
            target=clean_optional_string(data.get("target")),
            authorization_ack=bool(data.get("authorization_ack", False)),
            scan_profile=scan_profile,
            external_tools=bool(data.get("external_tools", False)),
            nuclei=bool(data.get("nuclei", False)),
            business_scan=bool(data.get("business_scan", True)),
            generate_report=bool(data.get("generate_report", True)),
            openapi_source=clean_optional_string(data.get("openapi_source")),
            traffic_source=clean_optional_string(data.get("traffic_source")),
            compare_history=bool(data.get("compare_history", True)),
            allow_unsafe_methods=bool(data.get("allow_unsafe_methods", False)),
            needs_clarification=bool(data.get("needs_clarification", False)),
            clarification_question=clean_optional_string(data.get("clarification_question")),
            rationale=str(data.get("rationale") or ""),
        )


@dataclass(frozen=True)
class AgentAction:
    action: str
    parameters: dict[str, Any]
    reasoning: str = ""

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> "AgentAction":
        action = str(data.get("action") or "ask_user").strip().lower()
        if action not in {
            "ask_user",
            "init_run",
            "import_openapi",
            "import_traffic",
            "promote_assets",
            "run_tool",
            "run_workflow",
            "reflect",
            "generate_report",
            "compare_history",
            "finish",
        }:
            action = "ask_user"
        parameters = data.get("parameters")
        if not isinstance(parameters, dict):
            parameters = {}
        if parameters.get("allow_unsafe_methods") is True:
            parameters["allow_unsafe_methods"] = False
        return cls(
            action=action,
            parameters=parameters,
            reasoning=str(data.get("reasoning") or ""),
        )


class ConversationPlanner:
    def __init__(self, llm_config: dict[str, Any]) -> None:
        self.llm_config = llm_config
        self.client = create_llm_client(llm_config)
        self.model = str(llm_config.get("model", "gpt-5.5"))
        self.messages: list[dict[str, str]] = [
            {"role": "system", "content": ACTION_SYSTEM_PROMPT}
        ]

    def plan(self, user_message: str) -> AgentIntent:
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_message},
        ]
        try:
            response = self.client.responses.create(
                model=self.model,
                input=messages,
                max_output_tokens=900,
            )
        except OpenAIError as exc:
            raise LLMConfigError(f"LLM planning failed: {exc}") from exc
        output_text = str(getattr(response, "output_text", "")).strip()
        return parse_intent_json(output_text)

    def next_action(self, user_message: str, state: dict[str, Any]) -> AgentAction:
        prompt = {
            "user_message": user_message,
            "agent_state": state,
        }
        self.messages.append(
            {
                "role": "user",
                "content": json.dumps(prompt, ensure_ascii=False, indent=2),
            }
        )
        try:
            response = self.client.responses.create(
                model=self.model,
                input=self.messages,
                max_output_tokens=1000,
            )
        except OpenAIError as exc:
            raise LLMConfigError(f"LLM action planning failed: {exc}") from exc
        output_text = str(getattr(response, "output_text", "")).strip()
        try:
            action = parse_action_json(output_text)
        except (json.JSONDecodeError, ValueError):
            action = self.repair_next_action(output_text, state)
        self.messages.append({"role": "assistant", "content": action_to_json(action)})
        return action

    def repair_next_action(self, invalid_output: str, state: dict[str, Any]) -> AgentAction:
        self.messages.append(
            {
                "role": "assistant",
                "content": invalid_output[:2000],
            }
        )
        self.messages.append(
            {
                "role": "user",
                "content": (
                    "上一次输出不是合法 JSON。不要解释，不要使用 Markdown。"
                    "请只按 action schema 重新输出一个 JSON 对象。"
                ),
            }
        )
        try:
            response = self.client.responses.create(
                model=self.model,
                input=self.messages,
                max_output_tokens=1000,
            )
            repaired_text = str(getattr(response, "output_text", "")).strip()
            return parse_action_json(repaired_text)
        except (OpenAIError, json.JSONDecodeError, ValueError):
            return fallback_action_from_state(state)

    def reflect(self, user_message: str, state: dict[str, Any]) -> dict[str, Any]:
        prompt = {
            "task": "基于当前安全上下文进行反思：提出可验证假设、下一步验证策略、误报规避策略。",
            "user_message": user_message,
            "agent_state": state,
        }
        messages = [
            {"role": "system", "content": ACTION_SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(prompt, ensure_ascii=False, indent=2)},
        ]
        try:
            response = self.client.responses.create(
                model=self.model,
                input=messages,
                max_output_tokens=1200,
            )
        except OpenAIError as exc:
            raise LLMConfigError(f"LLM reflection failed: {exc}") from exc
        output_text = str(getattr(response, "output_text", "")).strip()
        try:
            data = json.loads(extract_json_object(output_text))
        except (json.JSONDecodeError, ValueError):
            return {
                "hypotheses": [],
                "next_strategy": "LLM reflection output was not valid JSON; continue with stored findings and conservative validation.",
                "false_positive_adjustments": [],
                "raw_output_preview": output_text[:500],
            }
        if not isinstance(data, dict):
            return {
                "hypotheses": [],
                "next_strategy": "LLM reflection returned a non-object value; continue conservatively.",
                "false_positive_adjustments": [],
            }
        return data


def parse_intent_json(output_text: str) -> AgentIntent:
    data = json.loads(extract_json_object(output_text))
    if not isinstance(data, dict):
        raise ValueError("LLM planner must return a JSON object.")
    intent = AgentIntent.from_mapping(data)
    if not intent.target and not intent.needs_clarification:
        return AgentIntent.from_mapping(
            {
                **data,
                "needs_clarification": True,
                "clarification_question": "请告诉我要测试的 URL、域名或 IP。",
            }
        )
    if not intent.authorization_ack and not intent.needs_clarification:
        return AgentIntent.from_mapping(
            {
                **data,
                "needs_clarification": True,
                "clarification_question": "请确认你拥有该资产或已获得明确授权后再继续。",
            }
        )
    return intent


def parse_action_json(output_text: str) -> AgentAction:
    data = json.loads(extract_json_object(output_text))
    if not isinstance(data, dict):
        raise ValueError("LLM action planner must return a JSON object.")
    return AgentAction.from_mapping(data)


def action_to_json(action: AgentAction) -> str:
    return json.dumps(
        {
            "action": action.action,
            "parameters": action.parameters,
            "reasoning": action.reasoning,
        },
        ensure_ascii=False,
    )


def fallback_action_from_state(state: dict[str, Any]) -> AgentAction:
    run_id = state.get("run_id")
    if not run_id:
        return AgentAction(
            "ask_user",
            {"message": "当前还没有可继续的任务上下文，请重新说明目标和授权情况。"},
            "缺少 run 上下文，先请用户补充目标和授权信息。",
        )

    intent_hints = state.get("user_intent_hints") if isinstance(state.get("user_intent_hints"), dict) else {}
    promote_action = fallback_promote_assets_action(state, intent_hints)
    if promote_action is not None:
        return promote_action
    subdomain_action = fallback_subdomain_testing_action(state, intent_hints)
    if subdomain_action is not None:
        return subdomain_action

    memory = state.get("memory") if isinstance(state.get("memory"), dict) else {}
    counts = memory.get("counts") if isinstance(memory.get("counts"), dict) else {}
    endpoint_count = int(counts.get("endpoints", 0) or 0)
    finding_count = int(counts.get("findings", 0) or 0)
    tool_count = int(counts.get("tool_runs", 0) or 0)
    target = state.get("target")
    raw_requested_focus = intent_hints.get("requested_focus")
    requested_focus = [
        str(item)
        for item in (raw_requested_focus if isinstance(raw_requested_focus, list) else [])
    ]
    finding_summaries = []
    safe_context = state.get("llm_safe_context") if isinstance(state.get("llm_safe_context"), dict) else {}
    if isinstance(safe_context.get("finding_summaries"), list):
        finding_summaries = [item for item in safe_context["finding_summaries"] if isinstance(item, dict)]
    brute_force_gate = fallback_bruteforce_action(intent_hints, str(target or ""))
    if brute_force_gate is not None:
        return brute_force_gate
    asset_action = fallback_asset_discovery_action(state, intent_hints, str(target or ""))
    if asset_action is not None:
        return asset_action
    targeted_followup = fallback_targeted_followup_action(state, requested_focus, str(target or ""))
    if targeted_followup is not None:
        return targeted_followup
    probe_action = fallback_payload_probe_from_findings(finding_summaries, str(target or ""))
    if finding_count > 0 and probe_action is not None:
        return probe_action
    feature_action = fallback_feature_hypothesis_action(state, str(target or ""))
    if feature_action is not None:
        return feature_action
    if endpoint_count == 0:
        return AgentAction(
            "run_tool",
            {"tool_name": "web_probe", "tool_input": {"url": target}, "allow_unsafe_methods": False},
            "当前缺少基础响应证据，先获取目标 HTTP 状态、标题、响应头和服务线索。",
        )
    if tool_count < 4:
        return AgentAction(
            "run_tool",
            {"tool_name": "site_crawl", "tool_input": {"url": target}, "allow_unsafe_methods": False},
            "当前攻击面证据仍较少，继续提取页面链接、表单、脚本和参数。",
        )
    if finding_count > 0:
        return AgentAction(
            "generate_report",
            {"allow_unsafe_methods": False},
            "当前已有发现和证据，先生成阶段性报告，避免继续重复低价值探测。",
        )
    return AgentAction(
        "reflect",
        {"allow_unsafe_methods": False},
        "当前已有基础证据但缺少明确下一步，先反思已有结果并调整策略。",
    )


def fallback_feature_hypothesis_action(state: dict[str, Any], target: str) -> AgentAction | None:
    research_context = state.get("research_context") if isinstance(state.get("research_context"), dict) else {}
    hypotheses = research_context.get("feature_hypotheses")
    items = [item for item in hypotheses if isinstance(item, dict)] if isinstance(hypotheses, list) else []
    if not items:
        return None
    recent_tools = recent_tool_names(state)
    for item in sorted(items, key=lambda value: is_generic_feature_hypothesis(value)):
        evidence = item.get("evidence") if isinstance(item.get("evidence"), dict) else {}
        endpoints = evidence.get("endpoints") if isinstance(evidence.get("endpoints"), list) else []
        parameters = evidence.get("parameters") if isinstance(evidence.get("parameters"), list) else []
        suggested_tools = [
            str(tool)
            for tool in (item.get("suggested_tools") if isinstance(item.get("suggested_tools"), list) else [])
        ]
        tool_name = choose_feature_tool(suggested_tools, recent_tools)
        if not tool_name:
            continue
        url = first_endpoint_url(endpoints) or target
        if tool_name == "llm_payload_probe" and parameters:
            return AgentAction(
                "run_tool",
                {
                    "tool_name": "llm_payload_probe",
                    "tool_input": {
                        "probes": [
                            {
                                "url": url,
                                "method": "GET",
                                "parameter": str(parameters[0]),
                                "payload": "vulnAgentFeatureProbe",
                                "vulnerability_type": "generic",
                                "expected_observation": f"围绕功能点 {evidence.get('feature_name') or '-'} 观察输入是否反射、编码或造成响应差异。",
                            }
                        ]
                    },
                    "allow_unsafe_methods": False,
                },
                feature_fallback_reason(item, "使用已有参数执行低风险 marker probe"),
            )
        if tool_name == "business_logic":
            return AgentAction(
                "run_tool",
                {
                    "tool_name": "business_logic",
                    "tool_input": {"url": target, "endpoints": endpoints},
                    "allow_unsafe_methods": False,
                },
                feature_fallback_reason(item, "对功能点做认证态/去认证态或认证流量差异重放"),
            )
        if tool_name == "advanced_vuln_scan":
            endpoint_urls = [str(endpoint.get("url") or "") for endpoint in endpoints if isinstance(endpoint, dict)]
            return AgentAction(
                "run_tool",
                {
                    "tool_name": "advanced_vuln_scan",
                    "tool_input": {"url": target, "endpoint_urls": endpoint_urls, "max_endpoints": 120},
                    "allow_unsafe_methods": False,
                },
                feature_fallback_reason(item, "对功能点关联 API 做低风险未授权和参数边界验证"),
            )
        if tool_name in {"site_crawl", "playwright_crawl", "web_probe"}:
            return AgentAction(
                "run_tool",
                {
                    "tool_name": tool_name,
                    "tool_input": {"url": url},
                    "allow_unsafe_methods": False,
                },
                feature_fallback_reason(item, "补充功能点页面、表单、脚本和接口证据"),
            )
        if tool_name == "import_traffic":
            return AgentAction(
                "ask_user",
                {
                    "message": (
                        f"功能点「{evidence.get('feature_name') or '-'}」需要认证流量才能继续验证。"
                        "请提供 Burp XML/HAR、原始 HTTP 请求文件或测试账号 Cookie。"
                    )
                },
                feature_fallback_reason(item, "缺少认证流量，先请求用户补充上下文"),
            )
    return None


def choose_feature_tool(suggested_tools: list[str], recent_tools: set[str]) -> str | None:
    for tool in suggested_tools:
        if tool == "import_traffic":
            return tool
        if tool not in recent_tools:
            return tool
    return None


def is_generic_feature_hypothesis(hypothesis: dict[str, Any]) -> bool:
    evidence = hypothesis.get("evidence") if isinstance(hypothesis.get("evidence"), dict) else {}
    feature_id = str(evidence.get("feature_id") or "")
    feature_name = str(evidence.get("feature_name") or "")
    return feature_id == "feature-parameters" or feature_name in {"参数化接口", "未知功能"}


def recent_tool_names(state: dict[str, Any]) -> set[str]:
    names = set()
    completed_actions = state.get("completed_actions") if isinstance(state.get("completed_actions"), list) else []
    for item in completed_actions[-8:]:
        if not isinstance(item, dict):
            continue
        parameters = item.get("parameters") if isinstance(item.get("parameters"), dict) else {}
        tool = parameters.get("tool_name")
        if tool:
            names.add(str(tool))
    safe_context = state.get("llm_safe_context") if isinstance(state.get("llm_safe_context"), dict) else {}
    recent_results = safe_context.get("recent_tool_results") if isinstance(safe_context.get("recent_tool_results"), list) else []
    for item in recent_results[:8]:
        if isinstance(item, dict) and item.get("tool"):
            names.add(str(item["tool"]))
    return names


def first_endpoint_url(endpoints: list[Any]) -> str | None:
    for endpoint in endpoints:
        if isinstance(endpoint, dict) and endpoint.get("url"):
            return str(endpoint["url"])
    return None


def feature_fallback_reason(hypothesis: dict[str, Any], experiment: str) -> str:
    evidence = hypothesis.get("evidence") if isinstance(hypothesis.get("evidence"), dict) else {}
    return (
        f"根据已有功能点证据，当前围绕「{evidence.get('feature_name') or '-'}」验证：{hypothesis.get('title') or '-'}。"
        f"实验：{experiment}。"
    )


def fallback_promote_assets_action(state: dict[str, Any], intent_hints: dict[str, Any]) -> AgentAction | None:
    if not bool(intent_hints.get("candidate_scope_confirmed")):
        return None
    safe_context = state.get("llm_safe_context") if isinstance(state.get("llm_safe_context"), dict) else {}
    asset_hints = safe_context.get("asset_hints") if isinstance(safe_context.get("asset_hints"), dict) else {}
    candidate_assets = asset_hints.get("candidate_assets") if isinstance(asset_hints.get("candidate_assets"), list) else []
    if not candidate_assets:
        return None
    hosts = [
        str(item.get("host") or "")
        for item in candidate_assets
        if isinstance(item, dict) and item.get("host")
    ]
    if not hosts:
        return None
    return AgentAction(
        "promote_assets",
        {"hosts": hosts, "allow_unsafe_methods": False},
        "用户已确认将候选资产加入主动扫描范围，先把候选资产提升为 in_scope 并同步扩展 run 作用域。",
    )


def fallback_subdomain_testing_action(state: dict[str, Any], intent_hints: dict[str, Any]) -> AgentAction | None:
    if not bool(intent_hints.get("subdomain_testing_requested")):
        return None
    safe_context = state.get("llm_safe_context") if isinstance(state.get("llm_safe_context"), dict) else {}
    asset_hints = safe_context.get("asset_hints") if isinstance(safe_context.get("asset_hints"), dict) else {}
    in_scope_assets = asset_hints.get("in_scope_assets") if isinstance(asset_hints.get("in_scope_assets"), list) else []
    hosts = [
        str(item.get("host") or "")
        for item in in_scope_assets
        if isinstance(item, dict) and item.get("host")
    ]
    target = next_subdomain_target(hosts, state)
    if not target:
        return None
    return AgentAction(
        "run_tool",
        {
            "tool_name": "safe_scan",
            "tool_input": {"url": target},
            "allow_unsafe_methods": False,
        },
        "用户明确要求依次测试已授权子域名，选择下一个 in_scope 子域名执行低风险 safe_scan，而不是直接生成报告。",
    )


def next_subdomain_target(hosts: list[str], state: dict[str, Any]) -> str | None:
    root_host = host_from_target(str(state.get("target") or ""))
    recent_targets = recent_tool_target_hosts(state)
    for host in hosts:
        if not host or host == root_host:
            continue
        if host not in recent_targets:
            return f"https://{host}"
    for host in hosts:
        if host and host != root_host:
            return f"https://{host}"
    return None


def recent_tool_target_hosts(state: dict[str, Any]) -> set[str]:
    result: set[str] = set()
    completed_actions = state.get("completed_actions") if isinstance(state.get("completed_actions"), list) else []
    for action in completed_actions[-20:]:
        if not isinstance(action, dict):
            continue
        parameters = action.get("parameters") if isinstance(action.get("parameters"), dict) else {}
        tool_input = parameters.get("tool_input") if isinstance(parameters.get("tool_input"), dict) else {}
        for key in ("url", "target", "host", "domain"):
            host = host_from_target(str(tool_input.get(key) or parameters.get(key) or ""))
            if host:
                result.add(host)
    return result


def host_from_target(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return ""
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    return cleaned.split("/", 1)[0].split(":", 1)[0].lower().rstrip(".")


def fallback_asset_discovery_action(
    state: dict[str, Any],
    intent_hints: dict[str, Any],
    target: str,
) -> AgentAction | None:
    raw_requested_focus = intent_hints.get("requested_focus")
    requested_focus = {
        str(item)
        for item in (raw_requested_focus if isinstance(raw_requested_focus, list) else [])
    }
    if not bool(intent_hints.get("wants_asset_discovery")) and "asset_discovery" not in requested_focus:
        return None
    safe_context = state.get("llm_safe_context") if isinstance(state.get("llm_safe_context"), dict) else {}
    recent_tools = safe_context.get("recent_tool_results") if isinstance(safe_context.get("recent_tool_results"), list) else []
    if any(isinstance(item, dict) and item.get("tool") == "asset_discovery" for item in recent_tools):
        return None
    return AgentAction(
        "run_tool",
        {
            "tool_name": "asset_discovery",
            "tool_input": {"target": target},
            "allow_unsafe_methods": False,
        },
        "用户当前询问相关资产，应优先调用 asset_discovery 聚合 OneForAll、证书透明度和测绘平台结果，而不是只做单点 TLS/DNS 探测。",
    )


def fallback_bruteforce_action(intent_hints: dict[str, Any], target: str) -> AgentAction | None:
    raw_requested_focus = intent_hints.get("requested_focus")
    requested_focus = {
        str(item)
        for item in (raw_requested_focus if isinstance(raw_requested_focus, list) else [])
    }
    if not bool(intent_hints.get("brute_force_requested")) and "brute_force" not in requested_focus:
        return None
    missing = missing_bruteforce_parameters(intent_hints)
    if not missing:
        return None
    return AgentAction(
        "ask_user",
        {
            "message": (
                f"可以继续评估 {target or '当前目标'} 的弱口令风险，但还缺少必要参数："
                f"{'、'.join(missing)}。请提供登录入口，或明确允许我先自动发现登录入口；"
                "同时提供用户名/密码列表，或明确允许使用内置弱口令字典，并说明低速率限制和账号锁定风险要求。"
            )
        },
        "弱口令爆破是高影响主动测试，当前只确认了部分条件；在登录入口、字典和速率约束完整前不能执行工具调用。",
    )


def missing_bruteforce_parameters(intent_hints: dict[str, Any]) -> list[str]:
    missing = []
    if not intent_hints.get("brute_force_authorized"):
        missing.append("明确的弱口令爆破授权")
    if not (intent_hints.get("brute_force_allows_login_discovery") or intent_hints.get("brute_force_login_endpoint")):
        missing.append("登录入口或允许自动发现登录入口")
    if not (intent_hints.get("brute_force_has_credentials") or intent_hints.get("brute_force_allows_builtin_wordlist")):
        missing.append("用户名/密码列表或内置弱口令字典许可")
    if not intent_hints.get("brute_force_rate_confirmed"):
        missing.append("低速率和账号锁定风险约束")
    return missing


def fallback_targeted_followup_action(
    state: dict[str, Any],
    requested_focus: list[str],
    target: str,
) -> AgentAction | None:
    research_context = state.get("research_context") if isinstance(state.get("research_context"), dict) else {}
    research_focus = {
        str(item)
        for item in (research_context.get("focus") if isinstance(research_context.get("focus"), list) else [])
    }
    if not requested_focus and not research_focus:
        return None
    focus = set(requested_focus) | research_focus
    safe_context = state.get("llm_safe_context") if isinstance(state.get("llm_safe_context"), dict) else {}
    surface = safe_context.get("attack_surface_hints") if isinstance(safe_context.get("attack_surface_hints"), dict) else {}
    endpoints = [
        str(item.get("url") or "")
        for item in surface.get("recent_endpoints", [])
        if isinstance(item, dict) and item.get("url")
    ]
    has_auth_context = bool(state.get("auth_profiles")) or bool(safe_context.get("imported_requests"))
    if should_retry_business_logic_for_authz(focus, safe_context):
        return AgentAction(
            "run_tool",
            {
                "tool_name": "business_logic",
                "tool_input": {"url": target, "endpoints": []},
                "allow_unsafe_methods": False,
            },
            "当前研究焦点是授权/越权，且 business_logic 之前因认证上下文条件被跳过；优先重试业务逻辑重放，单份认证抓包也可做认证/未认证对比。",
        )
    if focus & {"authorization_logic", "idor", "graphql"}:
        return AgentAction(
            "run_tool",
            {
                "tool_name": "advanced_vuln_scan",
                "tool_input": {
                    "url": target,
                    "endpoint_urls": endpoints,
                    "max_endpoints": 120,
                },
                "allow_unsafe_methods": False,
            },
            "用户当前目标指向未授权访问或 GraphQL introspection，调用 advanced_vuln_scan 对已发现 API 做低风险验证。",
        )
    if focus & {"mass_assignment"}:
        if has_auth_context:
            return AgentAction(
                "run_tool",
                {
                    "tool_name": "business_logic",
                    "tool_input": {"url": target, "endpoints": []},
                    "allow_unsafe_methods": False,
                },
                "用户当前目标指向 Mass Assignment，且存在认证上下文，调用 business_logic 做差异重放。",
            )
        return AgentAction(
            "ask_user",
            {
                "message": (
                    "继续做 Mass Assignment 需要可重放的认证请求或测试账号上下文。"
                    "请提供 Burp XML/HAR、Cookie，或配置两个测试账号后我再继续。"
                )
            },
            "用户当前目标指向 Mass Assignment；缺少认证流量时不能可靠验证，先请求必要上下文。",
        )
    return None


def should_retry_business_logic_for_authz(focus: set[str], safe_context: dict[str, Any]) -> bool:
    if not (focus & {"authorization_logic", "idor", "mass_assignment"}):
        return False
    recent_tools = safe_context.get("recent_tool_results") if isinstance(safe_context.get("recent_tool_results"), list) else []
    return any(
        isinstance(item, dict)
        and item.get("tool") == "business_logic"
        and item.get("status") in {"skipped", "error"}
        and (
            item.get("error_type") == "permission_denied"
            or "auth profile" in str(item.get("message") or "").lower()
            or "认证" in str(item.get("message") or "")
        )
        for item in recent_tools
    )


def fallback_payload_probe_from_findings(
    finding_summaries: list[dict[str, Any]],
    default_target: str,
) -> AgentAction | None:
    for finding in finding_summaries:
        title = str(finding.get("title") or "").lower()
        url = str(finding.get("url") or default_target)
        if not url:
            continue
        if "xss" in title or "reflect" in title:
            return AgentAction(
                "run_tool",
                {
                    "tool_name": "llm_payload_probe",
                    "tool_input": {
                        "probes": [
                            {
                                "url": url,
                                "method": "GET",
                                "parameter": infer_parameter_from_url(url) or "locale",
                                "payload": "vulnAgentProbe",
                                "vulnerability_type": "xss",
                                "expected_observation": "观察 payload 是否在响应中原样反射、编码后反射或导致响应差异。",
                            }
                        ]
                    },
                    "allow_unsafe_methods": False,
                },
                "当前已有反射类 finding，调用 llm_payload_probe 做低风险复核。",
            )
        if any(token in title for token in ("sql", "sqli", "xxe", "ssrf", "redirect")):
            return AgentAction(
                "run_tool",
                {
                    "tool_name": "llm_payload_probe",
                    "tool_input": {
                        "probes": [
                            {
                                "url": url,
                                "method": "GET",
                                "parameter": infer_parameter_from_url(url),
                                "payload": "vulnAgentProbe",
                                "vulnerability_type": "generic",
                                "expected_observation": "观察响应状态、正文长度和 marker 反射差异。",
                            }
                        ]
                    },
                    "allow_unsafe_methods": False,
                },
                "当前已有疑似漏洞，调用 llm_payload_probe 执行低风险 marker 复核。",
            )
    return None


def infer_parameter_from_url(url: str) -> str | None:
    query = url.split("?", 1)[1] if "?" in url else ""
    if not query:
        return None
    first = query.split("&", 1)[0]
    name = first.split("=", 1)[0].strip()
    return name or None


def extract_json_object(text: str) -> str:
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
    if fenced:
        return fenced.group(1)
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("LLM planner did not return JSON.")
    return text[start : end + 1]


def clean_optional_string(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"null", "none", "-"}:
        return None
    return text
