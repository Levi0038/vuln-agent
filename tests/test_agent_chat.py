from pathlib import Path

from typer.testing import CliRunner

from helpers import start_server
from vuln_agent.agent import AgentAction, AgentIntent, parse_action_json, parse_intent_json
from vuln_agent.cli import app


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
    assert "LLM Action Trace" in result.output
    assert "Agent Result" in result.output
    assert len(run_dirs) == 1
    assert (run_dirs[0] / "report.md").is_file()
    assert (run_dirs[0] / "report.json").is_file()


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
