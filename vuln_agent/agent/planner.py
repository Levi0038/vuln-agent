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
- 如果目标是域名且资产面仍很窄，应考虑 run_tool 调用 asset_discovery 查询子域名、证书透明度、OneForAll 和已配置测绘平台候选资产；如果目标是 IP，应考虑 asset_discovery 做反向 DNS 和测绘平台资产查询。
- 如果已有 endpoint/parameter/finding，不要重复做同一种信息收集；应转入验证、反思、报告或询问缺失上下文。
- reasoning 必须使用中文，结合本轮证据说明“为什么现在做这一步”，不要输出英文分析。

你可以选择的动作：
- ask_user：缺少目标、授权、关键凭据或需要用户确认时使用。
- init_run：创建一次扫描 run。必须已经确认授权。
- import_openapi：导入 OpenAPI/Swagger 文档。
- import_traffic：导入 Burp XML、HAR 或原始 HTTP 请求，用于后续请求重放和业务漏洞检测；当用户提到 Burp、HAR、抓包、请求文件、重放请求时优先使用。
- run_tool：调用一个细粒度工具。你必须根据安全上下文、工具目录、工具结果和 false_positive_memory 选择工具，而不是机械运行所有工具。
- run_workflow：运行 LangGraph 工作流，内部会调用 recon/crawl/surface/safe_scan/business_scan/nuclei 等工具。
- reflect：基于最近工具结果生成“假设 -> 验证 -> 反思 -> 调整”的下一步策略，并记录到记忆。
- generate_report：根据 run.db 生成 Markdown/JSON 报告。
- compare_history：与历史同目标扫描做 finding 对比。
- finish：结束本轮任务，解释结果。

安全规则：
- 没有明确授权表达，不能 init_run，必须 ask_user。
- 不要打开破坏性测试。allow_unsafe_methods 必须保持 false。
- 你可以调用 nuclei、katana、nmap、pd_httpx 等外部工具；当用户表达“找漏洞、漏洞挖掘、安全测试、渗透、完整、深入、外部工具、nuclei”等意图时应倾向深入，但仍要由证据决定下一步工具，而不是固定全跑。
- 不要把 nuclei 当作默认泛扫工具。只有用户明确点名 nuclei，或已有精确模板/明确技术栈/少量高价值路径时才选择 nuclei；否则优先 safe_scan、advanced_vuln_scan、目录探测、指纹识别或报告限制说明。
- llm_payload_probe 是通用低风险验证工具：你负责生成 probes，每个 probe 包含 url、method、parameter、payload、vulnerability_type、expected_observation。只允许 GET/HEAD 语义的低风险 payload；禁止 time-based SQLi、文件读取、外带 XXE、命令执行、破坏性写入等 payload。
- nmap 属于主动端口探测，不是被动发现。只有当 DNS/IP/服务指纹提示 Web 之外的服务风险，或用户明确要求端口探测时才调用；不要把它作为每轮漏洞挖掘的固定步骤。
- asset_discovery 是被动资产扩展工具，会产出 candidate/in_scope 资产。candidate 资产只能用于报告、用户筛选或被动验证，不能直接进入主动测试。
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
  "action": "ask_user|init_run|import_openapi|import_traffic|run_tool|run_workflow|reflect|generate_report|compare_history|finish",
  "parameters": {
    "target": "URL/domain/IP 或 null",
    "authorization_ack": true/false,
    "scan_profile": "passive|standard|full",
    "external_tools": true/false,
    "nuclei": true/false,
    "openapi_source": "路径/URL 或 null",
    "traffic_source": "Burp XML/HAR/原始 HTTP 请求文件路径或 null",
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
            {"message": "LLM 没有输出合法动作 JSON，请重新说明目标和授权情况。"},
            "LLM 输出格式异常且无法自动修复，回退到用户确认。",
        )

    memory = state.get("memory") if isinstance(state.get("memory"), dict) else {}
    counts = memory.get("counts") if isinstance(memory.get("counts"), dict) else {}
    endpoint_count = int(counts.get("endpoints", 0) or 0)
    finding_count = int(counts.get("findings", 0) or 0)
    tool_count = int(counts.get("tool_runs", 0) or 0)
    target = state.get("target")
    finding_summaries = []
    safe_context = state.get("llm_safe_context") if isinstance(state.get("llm_safe_context"), dict) else {}
    if isinstance(safe_context.get("finding_summaries"), list):
        finding_summaries = [item for item in safe_context["finding_summaries"] if isinstance(item, dict)]
    probe_action = fallback_payload_probe_from_findings(finding_summaries, str(target or ""))
    if finding_count > 0 and probe_action is not None:
        return probe_action
    if endpoint_count == 0:
        return AgentAction(
            "run_tool",
            {"tool_name": "web_probe", "tool_input": {"url": target}, "allow_unsafe_methods": False},
            "LLM 输出格式异常，按保守策略先获取基础 Web 响应。",
        )
    if tool_count < 4:
        return AgentAction(
            "run_tool",
            {"tool_name": "site_crawl", "tool_input": {"url": target}, "allow_unsafe_methods": False},
            "LLM 输出格式异常，按保守策略继续扩展攻击面。",
        )
    if finding_count > 0:
        return AgentAction(
            "generate_report",
            {"allow_unsafe_methods": False},
            "LLM 输出格式异常，已有发现，先生成报告供用户判断下一步。",
        )
    return AgentAction(
        "reflect",
        {"allow_unsafe_methods": False},
        "LLM 输出格式异常，已有基础证据，先进入反思整理阶段。",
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
                "LLM 输出格式异常，但当前任务是复核反射类 finding，按保守策略调用 llm_payload_probe。",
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
                "LLM 输出格式异常，但当前已有疑似漏洞，按保守策略执行低风险 marker probe。",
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
