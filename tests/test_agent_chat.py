from pathlib import Path

from typer.testing import CliRunner

from helpers import start_server
from vuln_agent.agent import AgentIntent, parse_intent_json
from vuln_agent.cli import app


class FakePlanner:
    def __init__(self, intent: AgentIntent) -> None:
        self.intent = intent
        self.messages: list[str] = []

    def plan(self, user_message: str) -> AgentIntent:
        self.messages.append(user_message)
        return self.intent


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
            AgentIntent(
                target=target_url,
                authorization_ack=True,
                scan_profile="passive",
                generate_report=True,
                compare_history=False,
                rationale="用户确认授权，执行低风险流程。",
            )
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
    assert "Agent Plan" in result.output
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
        AgentIntent(
            target="https://example.com",
            authorization_ack=False,
            needs_clarification=True,
            clarification_question="请先确认授权。",
        )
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
    assert "请先确认授权" in result.output
    assert not (tmp_path / "runs").exists()
