from pathlib import Path

from typer.testing import CliRunner

from helpers import start_server
from vuln_agent.agent import (
    AgentAction,
    AgentIntent,
    AgentSessionState,
    ConversationPlanner,
    parse_action_json,
    parse_intent_json,
    run_agent_conversation,
)
from vuln_agent.agent.intent_policy import apply_intent_overrides, infer_user_intent_hints
from vuln_agent.analysis.llm_reasoning import compress_tool_execution
from vuln_agent.cli import app
from vuln_agent.cli import build_payload_probe_lines
from vuln_agent.config import load_config


class FakePlanner:
    def __init__(self, actions: list[AgentAction], reflection: dict[str, object] | None = None) -> None:
        self.actions = list(actions)
        self.messages: list[dict[str, object]] = []
        self.reflection = reflection or {
            "hypotheses": [],
            "next_strategy": "finish",
            "false_positive_adjustments": [],
        }
        self.reflection_states: list[dict[str, object]] = []

    def next_action(self, user_message: str, state: dict[str, object]) -> AgentAction:
        self.messages.append({"message": user_message, "state": state})
        if not self.actions:
            return AgentAction("finish", {"message": "done"}, "测试默认结束")
        return self.actions.pop(0)

    def reflect(self, user_message: str, state: dict[str, object]) -> dict[str, object]:
        self.reflection_states.append(state)
        return self.reflection


class FakeLLMResponse:
    def __init__(self, output_text: str) -> None:
        self.output_text = output_text


class FakeResponses:
    def __init__(self, outputs: list[str]) -> None:
        self.outputs = list(outputs)

    def create(self, **_: object) -> FakeLLMResponse:
        return FakeLLMResponse(self.outputs.pop(0))


class FakeClient:
    def __init__(self, outputs: list[str]) -> None:
        self.responses = FakeResponses(outputs)


def test_parse_intent_json_requires_authorization_when_missing() -> None:
    intent = parse_intent_json(
        """
        {
          "target": "https://example.com",
          "authorization_ack": false,
          "scan_profile": "standard",
          "needs_clarification": false
        }
        """
    )

    assert intent.needs_clarification is True
    assert "授权" in intent.clarification_question


def test_parse_action_json_disables_unsafe_methods() -> None:
    action = parse_action_json(
        """
        {
          "action": "run_workflow",
          "parameters": {"allow_unsafe_methods": true},
          "reasoning": "测试"
        }
        """
    )

    assert action.action == "run_workflow"
    assert action.parameters["allow_unsafe_methods"] is False


def test_conversation_planner_repairs_non_json_action(monkeypatch) -> None:
    planner = ConversationPlanner({"api_key": "sk-test", "model": "test"})
    planner.client = FakeClient(
        [
            "我建议先调用 web_probe，但这里不是 JSON",
            """
            {
              "action": "run_tool",
              "parameters": {
                "tool_name": "web_probe",
                "tool_input": {"url": "https://example.com"},
                "allow_unsafe_methods": false
              },
              "reasoning": "修复为合法 JSON。"
            }
            """,
        ]
    )

    action = planner.next_action("我有授权，请测试 https://example.com", {"run_id": "r1"})

    assert action.action == "run_tool"
    assert action.parameters["tool_name"] == "web_probe"
    assert action.reasoning == "修复为合法 JSON。"


def test_conversation_planner_falls_back_when_repair_fails() -> None:
    planner = ConversationPlanner({"api_key": "sk-test", "model": "test"})
    planner.client = FakeClient(["not json", "still not json"])

    action = planner.next_action(
        "我有授权，请测试 https://example.com",
        {
            "run_id": "r1",
            "target": "https://example.com",
            "memory": {"counts": {"endpoints": 2, "findings": 0, "tool_runs": 1}},
        },
    )

    assert action.action == "run_tool"
    assert action.parameters["tool_name"] == "site_crawl"
    assert "输出格式异常" in action.reasoning


def test_conversation_planner_fallback_uses_payload_probe_for_xss_finding() -> None:
    planner = ConversationPlanner({"api_key": "sk-test", "model": "test"})
    planner.client = FakeClient(["not json", "still not json"])

    action = planner.next_action(
        "继续用 LLM payload probe 复核这个疑似漏洞",
        {
            "run_id": "r1",
            "target": "https://example.com",
            "memory": {"counts": {"endpoints": 4, "findings": 1, "tool_runs": 8}},
            "llm_safe_context": {
                "finding_summaries": [
                    {
                        "id": 1,
                        "title": "Potential reflected XSS sink",
                        "url": "https://example.com/login?locale=vulnAgentXss",
                    }
                ]
            },
        },
    )

    assert action.action == "run_tool"
    assert action.parameters["tool_name"] == "llm_payload_probe"
    probe = action.parameters["tool_input"]["probes"][0]
    assert probe["parameter"] == "locale"
    assert probe["vulnerability_type"] == "xss"


def test_payload_probe_summary_lines_show_negative_result() -> None:
    lines = build_payload_probe_lines(
        [
            {
                "type": "llm_payload_probe_result",
                "value": {
                    "parameter": "locale",
                    "payload": "<s>",
                    "finding_status": "informational",
                    "baseline_status": 200,
                    "test_status": 200,
                    "url": "https://example.com/login?locale=%3Cs%3E",
                    "payload_reflected_raw": False,
                    "payload_reflected_after_html_decode": False,
                    "reflection_context": "not_reflected",
                    "response_excerpt": "<html>login</html>",
                    "summary": "未观察到明确漏洞证据。",
                },
            }
        ]
    )

    assert lines
    assert "未见原样反射" in lines[0]
    assert "请求 https://example.com/login?locale=%3Cs%3E" in lines[0]
    assert "片段 `<html>login</html>`" in lines[0]
    assert "未观察到明确漏洞证据" in lines[0]


def test_payload_probe_tool_summary_keeps_concrete_evidence() -> None:
    summary = compress_tool_execution(
        "llm_payload_probe",
        {
            "status": "ok",
            "output": {
                "observations": [
                    {
                        "type": "llm_payload_probe_result",
                        "value": {
                            "url": "https://example.com/login?locale=vulnAgentProbe",
                            "parameter": "locale",
                            "payload": "vulnAgentProbe",
                            "baseline_status": 200,
                            "test_status": 200,
                            "payload_reflected_raw": True,
                            "payload_reflected_after_html_decode": True,
                            "reflection_context": "text",
                            "finding_status": "probable",
                            "response_excerpt": "locale=vulnAgentProbe",
                            "summary": "payload 在响应中原样反射。",
                        },
                    }
                ],
                "findings": [],
                "errors": [],
            },
        },
    )

    results = summary["payload_probe_results"]
    assert results[0]["parameter"] == "locale"
    assert results[0]["payload"] == "vulnAgentProbe"
    assert results[0]["payload_reflected_raw"] is True
    assert results[0]["response_excerpt"] == "locale=vulnAgentProbe"


def test_english_reasoning_is_rendered_as_chinese(tmp_path: Path, monkeypatch) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    fake_planner = FakePlanner(
        [
            AgentAction("init_run", {"target": "https://example.com", "authorization_ack": True}, "init"),
            AgentAction(
                "run_tool",
                {"tool_name": "web_probe", "tool_input": {"url": "https://example.com"}},
                "Starting attack surface recon with passive web_probe to get HTTP status and headers.",
            ),
            AgentAction("generate_report", {}, "生成报告。"),
        ]
    )
    monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "我确认有授权，请帮我找 https://example.com 的漏洞",
            "--config",
            str(config_path),
        ],
    )

    assert result.exit_code == 0
    assert "需要先获取目标的 HTTP 状态" in result.output
    assert "Starting attack surface" not in result.output


def test_vulnerability_hunt_intent_upgrades_scan_depth() -> None:
    hints = infer_user_intent_hints("我已有http://example.com/#/login的授权，帮我找出其中的漏洞")
    parameters = apply_intent_overrides(
        {"target": "http://example.com/#/login", "authorization_ack": True},
        hints,
    )

    assert parameters["target"] == "http://example.com/"
    assert parameters["intent_strategy"] == "evidence_driven_vulnerability_hunt"
    assert parameters["preferred_depth"] == "deep"
    assert "playwright_crawl" in parameters["suggested_tool_sequence"]
    assert "advanced_vuln_scan" in parameters["suggested_tool_sequence"]
    assert parameters["prefer_browser_crawl"] is True
    assert parameters["spa_url"] == "http://example.com/#/login"


def test_agent_command_runs_workflow_from_llm_plan(
    tmp_path: Path,
    monkeypatch,
) -> None:
    server, target_url = start_server()
    try:
        config_path = tmp_path / "config.yaml"
        config_path.write_text(
            f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
            encoding="utf-8",
        )
        fake_planner = FakePlanner(
            [
                AgentAction(
                    "init_run",
                    {"target": target_url, "authorization_ack": True},
                    "用户确认授权，先创建 run。",
                ),
                AgentAction(
                    "run_workflow",
                    {"scan_profile": "passive", "external_tools": False, "nuclei": False},
                    "根据当前记忆运行低风险工作流。",
                ),
                AgentAction("generate_report", {}, "工作流完成后生成报告。"),
                AgentAction("finish", {"message": "完成"}, "报告已生成，结束任务。"),
            ]
        )
        monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)

        result = CliRunner().invoke(
            app,
            [
                "agent",
                f"我确认有授权，请测试 {target_url}",
                "--config",
                str(config_path),
            ],
        )

        run_dirs = list((tmp_path / "runs").glob("*"))
    finally:
        server.shutdown()

    assert result.exit_code == 0
    assert "Agent Progress" in result.output
    assert "思考" in result.output
    assert "决策" in result.output
    assert "工作流" in result.output
    assert "完成" in result.output
    assert "Agent Summary" in result.output
    assert "详细报告" in result.output
    assert len(run_dirs) == 1
    assert (run_dirs[0] / "report.md").is_file()
    assert (run_dirs[0] / "report.json").is_file()


def test_agent_stops_after_generate_report_without_extra_finish(tmp_path: Path, monkeypatch) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    fake_planner = FakePlanner(
        [
            AgentAction("init_run", {"target": "https://example.com", "authorization_ack": True}, "init"),
            AgentAction("generate_report", {}, "生成报告。"),
            AgentAction("finish", {"message": "不应该执行"}, "不应该执行。"),
        ]
    )
    monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "我确认有授权，请帮我找 https://example.com 的漏洞",
            "--config",
            str(config_path),
        ],
    )

    assert result.exit_code == 0
    assert len(fake_planner.messages) == 2
    assert "不应该执行" not in result.output


def test_agent_command_asks_for_authorization_before_scanning(tmp_path: Path, monkeypatch) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    fake_planner = FakePlanner(
        [
            AgentAction(
                "ask_user",
                {"message": "请先确认授权。"},
                "没有明确授权，必须追问。",
            )
        ]
    )
    monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "帮我测 https://example.com",
            "--config",
            str(config_path),
        ],
    )

    assert result.exit_code == 0
    assert "Agent Progress" in result.output
    assert "需要输入" in result.output
    assert "请先确认授权" in result.output
    assert not (tmp_path / "runs").exists()


def test_agent_can_run_fine_grained_tool_and_record_reflection(tmp_path: Path, monkeypatch) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    fake_planner = FakePlanner(
        [
            AgentAction(
                "init_run",
                {"target": "https://example.com", "authorization_ack": True},
                "用户确认授权，创建 run。",
            ),
            AgentAction(
                "run_tool",
                {"tool_name": "echo_discovery", "tool_input": {"host": "example.com", "scheme": "https"}},
                "根据证据上下文先调用细粒度发现工具。",
            ),
            AgentAction(
                "reflect",
                {"message": "反思刚才的工具结果。"},
                "形成假设并调整下一步。",
            ),
            AgentAction("generate_report", {}, "生成报告。"),
            AgentAction("finish", {"message": "完成"}, "结束。"),
        ],
        reflection={
            "hypotheses": [{"target": "https://example.com", "risk": "surface expansion"}],
            "next_strategy": "run advanced_vuln_scan on discovered endpoints",
            "false_positive_adjustments": ["avoid repeated informational-only findings"],
        },
    )
    monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "我确认有授权，请测试 https://example.com",
            "--config",
            str(config_path),
        ],
    )

    run_dirs = list((tmp_path / "runs").glob("*"))
    assert result.exit_code == 0
    assert len(run_dirs) == 1
    assert fake_planner.reflection_states
    assert "llm_safe_context" in fake_planner.reflection_states[0]
    assert "tool_catalog" in fake_planner.reflection_states[0]
    import sqlite3

    with sqlite3.connect(run_dirs[0] / "run.db") as connection:
        observation_count = connection.execute(
            "SELECT COUNT(*) FROM observations WHERE type = 'llm_reflection'"
        ).fetchone()[0]
        tool_count = connection.execute(
            "SELECT COUNT(*) FROM tool_runs WHERE tool_name = 'echo_discovery'"
        ).fetchone()[0]
    assert observation_count == 1
    assert tool_count == 1


def test_agent_feeds_tool_summary_back_into_next_llm_step(tmp_path: Path, monkeypatch) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    fake_planner = FakePlanner(
        [
            AgentAction(
                "init_run",
                {"target": "https://example.com", "authorization_ack": True},
                "先建立 run。",
            ),
            AgentAction(
                "run_tool",
                {"tool_name": "echo_discovery", "tool_input": {"host": "example.com", "scheme": "https"}},
                "先用细粒度工具验证攻击面。",
            ),
            AgentAction("finish", {"message": "完成"}, "工具摘要已进入下一轮上下文。"),
        ]
    )
    monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "我确认有授权，请帮我找 https://example.com 的漏洞",
            "--config",
            str(config_path),
        ],
    )

    assert result.exit_code == 0
    assert len(fake_planner.messages) >= 3
    state_after_tool = fake_planner.messages[2]["state"]
    assert isinstance(state_after_tool, dict)
    assert state_after_tool["last_result"]["tool"] == "echo_discovery"
    assert state_after_tool["last_result"]["counts"]["endpoints"] == 0
    assert "reasoning_cues" in state_after_tool
    assert state_after_tool["research_context"]["mode"] == "research_loop"
    assert state_after_tool["research_context"]["hypotheses"]
    assert "tool_catalog" in state_after_tool
    assert "工具 echo_discovery 完成" in result.output


def test_agent_extends_budget_when_evidence_is_incomplete(tmp_path: Path, monkeypatch) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    actions = [
        AgentAction("init_run", {"target": "https://example.com", "authorization_ack": True}, "init"),
        *[
            AgentAction(
                "run_tool",
                {"tool_name": "echo_discovery", "tool_input": {"host": "example.com", "scheme": "https"}},
                f"tool {index}",
            )
            for index in range(8)
        ],
        AgentAction("generate_report", {}, "生成报告。"),
        AgentAction("finish", {"message": "完成"}, "结束。"),
    ]
    fake_planner = FakePlanner(actions)
    events = []

    result = run_agent_conversation(
        fake_planner,
        "我确认有授权，请帮我找 https://example.com 的漏洞",
        load_config(config_path, project_root=tmp_path),
        max_steps=4,
        progress_callback=events.append,
    )

    assert result.run_result is not None
    assert any(event.get("type") == "agent_budget_extended" for event in events)


def test_agent_business_logic_uses_configured_auth_profiles(tmp_path: Path, monkeypatch) -> None:
    server, target_url = start_server()
    try:
        config_path = tmp_path / "config.yaml"
        config_path.write_text(
            "\n".join(
                [
                    "app:",
                    f"  runs_dir: {tmp_path / 'runs'}",
                    "auth:",
                    "  profiles:",
                    "    user_a:",
                    "      headers:",
                    "        Cookie: user=a",
                    "    user_b:",
                    "      headers:",
                    "        Cookie: user=b",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        fake_planner = FakePlanner(
            [
                AgentAction("init_run", {"target": target_url, "authorization_ack": True}, "init"),
                AgentAction(
                    "run_tool",
                    {"tool_name": "web_probe", "tool_input": {"url": target_url}},
                    "先写入 endpoint。",
                ),
                AgentAction(
                    "run_tool",
                    {"tool_name": "business_logic", "tool_input": {"url": target_url}},
                    "使用配置的认证身份测试业务逻辑。",
                ),
                AgentAction("generate_report", {}, "生成报告。"),
                AgentAction("finish", {"message": "完成"}, "结束。"),
            ]
        )
        monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)

        result = CliRunner().invoke(
            app,
            [
                "agent",
                f"我确认有授权，请测试 {target_url}",
                "--config",
                str(config_path),
            ],
        )
    finally:
        server.shutdown()

    assert result.exit_code == 0
    assert "business_logic 完成 status=ok" in result.output


def test_agent_asset_discovery_uses_configured_sources(tmp_path: Path, monkeypatch) -> None:
    from vuln_agent.tools import asset_discovery

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "\n".join(
            [
                "app:",
                f"  runs_dir: {tmp_path / 'runs'}",
                "asset_discovery:",
                "  sources: [crtsh]",
                "  max_results: 5",
                "",
            ]
        ),
        encoding="utf-8",
    )
    fake_planner = FakePlanner(
        [
            AgentAction("init_run", {"target": "https://example.com", "authorization_ack": True}, "init"),
            AgentAction(
                "run_tool",
                {"tool_name": "asset_discovery", "tool_input": {"domain": "example.com"}},
                "当前只有主站资产，先通过被动资产发现扩展子域名候选资产。",
            ),
            AgentAction("generate_report", {}, "生成报告。"),
        ]
    )
    monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)
    monkeypatch.setattr(
        asset_discovery,
        "http_get",
        lambda *args, **kwargs: '[{"name_value": "api.example.com"}]',
    )

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "我确认有授权，请帮我找 https://example.com 的漏洞",
            "--config",
            str(config_path),
        ],
    )

    state_after_tool = fake_planner.messages[2]["state"]
    assert result.exit_code == 0
    assert fake_planner.messages[1]["state"]["tool_catalog"]
    assert "asset_discovery" in result.output
    assert state_after_tool["last_result"]["tool"] == "asset_discovery"


def test_agent_openapi_import_failure_does_not_crash(tmp_path: Path, monkeypatch) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    fake_planner = FakePlanner(
        [
            AgentAction("init_run", {"target": "https://example.com", "authorization_ack": True}, "init"),
            AgentAction(
                "import_openapi",
                {"openapi_source": "https://example.com/openapi.json"},
                "尝试导入候选 OpenAPI 文档。",
            ),
            AgentAction("generate_report", {}, "导入失败后先生成报告。"),
        ]
    )
    monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)
    monkeypatch.setattr(
        "vuln_agent.agent.runner.import_openapi_for_run",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("HTTP Error 404: Not Found")),
    )

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "我确认有授权，请帮我找 https://example.com 的漏洞",
            "--config",
            str(config_path),
        ],
    )

    assert result.exit_code == 0
    assert result.exception is None
    assert fake_planner.messages[2]["state"]["last_result"]["status"] == "error"


def test_agent_session_allows_followup_tool_call_without_repeating_target(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from vuln_agent.tools import asset_discovery

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        "\n".join(
            [
                "app:",
                f"  runs_dir: {tmp_path / 'runs'}",
                "asset_discovery:",
                "  sources: [reverse_dns]",
                "  max_results: 5",
                "",
            ]
        ),
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    fake_planner = FakePlanner(
        [
            AgentAction(
                "init_run",
                {"target": "http://192.0.2.10", "authorization_ack": True},
                "用户已确认授权，先创建 run。",
            ),
            AgentAction("finish", {"message": "先完成"}, "阶段性完成。"),
        ]
    )

    first = run_agent_conversation(
        fake_planner,
        "我已有 http://192.0.2.10 的授权，请先扫描",
        config,
    )

    assert first.run_result is not None
    assert first.session_state is not None
    assert first.session_state.run_id == first.run_result.run_id
    assert first.session_state.target == "http://192.0.2.10"

    monkeypatch.setattr(
        asset_discovery.socket,
        "gethostbyaddr",
        lambda ip: ("host.example.com", [], []),
    )
    followup_planner = FakePlanner(
        [
            AgentAction(
                "run_tool",
                {"tool_name": "asset_discovery", "tool_input": {}},
                "用户询问刚才 IP 的相关资产，沿用会话 run 调用被动资产发现。",
            ),
            AgentAction("generate_report", {}, "生成资产发现报告。"),
        ]
    )

    second = run_agent_conversation(
        followup_planner,
        "我是说找刚才 ip 的相关资产",
        config,
        session_state=first.session_state,
    )

    assert second.run_result is not None
    assert second.run_result.run_id == first.run_result.run_id
    first_followup_state = followup_planner.messages[0]["state"]
    assert first_followup_state["run_id"] == first.run_result.run_id
    assert first_followup_state["target"] == "http://192.0.2.10"
    assert first_followup_state["session"]["authorization_ack"] is True
    assert second.session_state is not None
    assert second.session_state.last_result["tool"] == "asset_discovery"


def test_agent_session_preserves_context_after_needs_input(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    fake_planner = FakePlanner(
        [
            AgentAction(
                "ask_user",
                {"message": "请提供测试账号 Cookie。"},
                "需要认证上下文。",
            )
        ]
    )
    previous = AgentSessionState(
        run_id=None,
        target="https://example.com",
        authorization_ack=True,
    )

    result = run_agent_conversation(
        fake_planner,
        "继续做越权验证",
        config,
        session_state=previous,
    )

    assert result.needs_input is True
    assert result.session_state is not None
    assert result.session_state.target == "https://example.com"
    assert result.session_state.authorization_ack is True


def test_agent_auto_initializes_run_when_first_action_is_tool(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    fake_planner = FakePlanner(
        [
            AgentAction(
                "run_tool",
                {
                    "target": "http://127.0.0.1:9/cas/login",
                    "tool_name": "web_probe",
                    "tool_input": {"url": "http://127.0.0.1:9/cas/login"},
                },
                "用户已获得授权，直接先用 web_probe 获取页面基础信息。",
            ),
            AgentAction("generate_report", {}, "生成报告。"),
        ]
    )
    events = []

    result = run_agent_conversation(
        fake_planner,
        "帮我查找这个页面及其相关联资产的漏洞http://127.0.0.1:9/cas/login，我已获得授权",
        config,
        progress_callback=events.append,
    )

    assert result.run_result is not None
    assert result.session_state is not None
    assert result.session_state.run_id == result.run_result.run_id
    assert any(event.get("action") == "init_run" for event in events)
    assert fake_planner.messages[0]["message"].startswith("帮我查找这个页面")
    assert len(list((tmp_path / "runs").glob("*"))) == 1


def test_agent_recovers_existing_run_from_user_message(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    first_planner = FakePlanner(
        [
            AgentAction(
                "init_run",
                {"target": "http://127.0.0.1:9/cas/login", "authorization_ack": True},
                "创建历史 run。",
            ),
            AgentAction("finish", {"message": "完成"}, "完成。"),
        ]
    )
    first = run_agent_conversation(
        first_planner,
        "我已获得授权，请测试 http://127.0.0.1:9/cas/login",
        config,
    )
    assert first.run_result is not None

    followup_planner = FakePlanner(
        [
            AgentAction(
                "run_tool",
                {
                    "tool_name": "llm_payload_probe",
                    "tool_input": {
                        "probes": [
                            {
                                "method": "GET",
                                "parameter": "locale",
                                "payload": "vulnAgentProbe",
                                "vulnerability_type": "xss",
                            }
                        ]
                    },
                },
                "用户指定历史 run，继续对 XSS 做低风险 payload probe。",
            ),
            AgentAction("generate_report", {}, "生成报告。"),
        ]
    )

    second = run_agent_conversation(
        followup_planner,
        f"继续测试{first.run_result.run_id}中的xss",
        config,
    )

    assert second.run_result is not None
    assert second.run_result.run_id == first.run_result.run_id
    recovered_state = followup_planner.messages[0]["state"]
    assert recovered_state["run_id"] == first.run_result.run_id
    assert recovered_state["target"] == "http://127.0.0.1:9"
    assert recovered_state["session"]["source"] == "message_run_id"


def test_agent_progress_prints_payload_probe_process(tmp_path: Path, monkeypatch) -> None:
    server, target_url = start_server()
    try:
        config_path = tmp_path / "config.yaml"
        config_path.write_text(
            f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
            encoding="utf-8",
        )
        target = f"{target_url}/reflect?locale=zh"
        fake_planner = FakePlanner(
            [
                AgentAction("init_run", {"target": target, "authorization_ack": True}, "创建 run。"),
                AgentAction(
                    "run_tool",
                    {
                        "tool_name": "llm_payload_probe",
                        "tool_input": {
                            "probes": [
                                {
                                    "url": target,
                                    "method": "GET",
                                    "parameter": "locale",
                                    "payload": "vulnAgentProbe123",
                                    "vulnerability_type": "xss",
                                }
                            ]
                        },
                    },
                    "用低风险 payload 复核 locale 参数是否反射。",
                ),
                AgentAction("generate_report", {}, "生成报告。"),
            ]
        )
        monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)

        result = CliRunner().invoke(
            app,
            [
                "agent",
                f"我确认有授权，请继续测试 {target} 的 xss",
                "--config",
                str(config_path),
            ],
        )
    finally:
        server.shutdown()

    assert result.exit_code == 0
    assert "Payload 复核过程" in result.output
    assert "vulnAgentProbe123" in result.output
    assert "参数 locale" in result.output
    assert "响应片段" in result.output
    assert "原样反射" in result.output


def test_agent_progress_prints_research_state(tmp_path: Path, monkeypatch) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    fake_planner = FakePlanner(
        [
            AgentAction("init_run", {"target": "https://example.com", "authorization_ack": True}, "创建 run。"),
            AgentAction("generate_report", {}, "生成报告。"),
        ]
    )
    monkeypatch.setattr("vuln_agent.cli.create_conversation_planner", lambda _: fake_planner)

    result = CliRunner().invoke(
        app,
        [
            "agent",
            "我确认有授权，请帮我深入挖掘 https://example.com 的漏洞",
            "--config",
            str(config_path),
        ],
    )

    assert result.exit_code == 0
    assert "研究 焦点=" in result.output
    assert "开放假设=" in result.output


def test_research_context_extends_budget_for_open_hypothesis(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    fake_planner = FakePlanner(
        [
            AgentAction("init_run", {"target": "https://example.com", "authorization_ack": True}, "创建 run。"),
            AgentAction(
                "run_tool",
                {"tool_name": "echo_discovery", "tool_input": {"host": "example.com", "scheme": "https"}},
                "验证攻击面尚未建立的假设。",
            ),
            AgentAction(
                "run_tool",
                {"tool_name": "echo_discovery", "tool_input": {"host": "example.com", "scheme": "https"}},
                "继续补充证据。",
            ),
            AgentAction("generate_report", {}, "生成报告。"),
        ]
    )
    events = []

    result = run_agent_conversation(
        fake_planner,
        "我确认有授权，请深入挖掘 https://example.com 的漏洞",
        config,
        max_steps=2,
        progress_callback=events.append,
    )

    assert result.run_result is not None
    assert any(event.get("type") == "agent_budget_extended" for event in events)
    assert any(event.get("type") == "research_state" for event in events)
