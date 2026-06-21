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
            compare_history=bool(data.get("compare_history", True)),
            allow_unsafe_methods=bool(data.get("allow_unsafe_methods", False)),
            needs_clarification=bool(data.get("needs_clarification", False)),
            clarification_question=clean_optional_string(data.get("clarification_question")),
            rationale=str(data.get("rationale") or ""),
        )


class ConversationPlanner:
    def __init__(self, llm_config: dict[str, Any]) -> None:
        self.llm_config = llm_config
        self.client = create_llm_client(llm_config)
        self.model = str(llm_config.get("model", "gpt-5.5"))
        self.messages: list[dict[str, str]] = [{"role": "system", "content": SYSTEM_PROMPT}]

    def plan(self, user_message: str) -> AgentIntent:
        self.messages.append({"role": "user", "content": user_message})
        try:
            response = self.client.responses.create(
                model=self.model,
                input=self.messages,
                max_output_tokens=900,
            )
        except OpenAIError as exc:
            raise LLMConfigError(f"LLM planning failed: {exc}") from exc
        output_text = str(getattr(response, "output_text", "")).strip()
        self.messages.append({"role": "assistant", "content": output_text})
        return parse_intent_json(output_text)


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
