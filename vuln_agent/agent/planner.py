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

ACTION_SYSTEM_PROMPT = """你是 vuln-agent 的核心推理 Agent，只输出 JSON。
你不是客服问答，也不是关键词路由器。你必须基于用户目标、当前记忆状态、工具结果和失败信息，自主规划下一步工具动作。

你可以选择的动作：
- ask_user：缺少目标、授权、关键凭据或需要用户确认时使用。
- init_run：创建一次扫描 run。必须已经确认授权。
- import_openapi：导入 OpenAPI/Swagger 文档。
- import_traffic：导入 Burp XML、HAR 或原始 HTTP 请求，用于后续请求重放和业务漏洞检测；当用户提到 Burp、HAR、抓包、请求文件、重放请求时优先使用。
- run_tool：调用一个细粒度工具。你必须根据安全上下文、工具结果和 false_positive_memory 选择工具，而不是机械运行所有工具。
- run_workflow：运行 LangGraph 工作流，内部会调用 recon/crawl/surface/safe_scan/business_scan/nuclei 等工具。
- reflect：基于最近工具结果生成“假设 -> 验证 -> 反思 -> 调整”的下一步策略，并记录到记忆。
- generate_report：根据 run.db 生成 Markdown/JSON 报告。
- compare_history：与历史同目标扫描做 finding 对比。
- finish：结束本轮任务，解释结果。

安全规则：
- 没有明确授权表达，不能 init_run，必须 ask_user。
- 不要打开破坏性测试。allow_unsafe_methods 必须保持 false。
- 你可以启用 external_tools 或 nuclei，但只在用户说“完整、深入、外部工具、nuclei”等意图时启用。
- 如果已有 run_id 和足够结果，优先 reflect、generate_report 或 finish，而不是重复扫描。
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
    "tool_name": "工具名或 null",
    "tool_input": {"url": "目标 URL 等工具入参"},
    "generate_report": true/false,
    "compare_history": true/false,
    "allow_unsafe_methods": false,
    "message": "对用户说的话"
  },
  "reasoning": "简短说明为什么下一步要这样做"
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
        self.messages.append({"role": "assistant", "content": output_text})
        return parse_action_json(output_text)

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
        data = json.loads(extract_json_object(output_text))
        if not isinstance(data, dict):
            raise ValueError("LLM reflection must return a JSON object.")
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
