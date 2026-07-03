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
from vuln_agent.agent.planner import fallback_action_from_state
from vuln_agent.agent.intent_policy import apply_intent_overrides, infer_user_intent_hints
from vuln_agent.analysis.llm_reasoning import compress_tool_execution
from vuln_agent.analysis.feature_map import build_feature_map
from vuln_agent.analysis.research import build_research_context
from vuln_agent.cli import app
from vuln_agent.cli import build_next_step_suggestions, build_payload_probe_lines, build_quick_replies
from vuln_agent.config import load_config
from vuln_agent.memory import MemoryStore
from vuln_agent.runs import create_run, load_run
from vuln_agent.safety import build_scope, classify_discovered_url
from vuln_agent.safety.scope import AssetScopeStatus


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


def scope_from_metadata_for_test(metadata: dict[str, object]):
    from vuln_agent.agent.runner import scope_from_metadata

    return scope_from_metadata(metadata)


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
    assert "输出格式异常" not in action.reasoning
    assert "攻击面证据" in action.reasoning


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


def test_followup_focus_overrides_old_finding_in_research_context() -> None:
    hints = infer_user_intent_hints("继续做未授权访问、Mass Assignment、GraphQL introspection 检测")
    context = build_research_context(
        {
            "counts": {"assets": 2, "endpoints": 12, "findings": 1, "tool_runs": 4},
            "attack_surface_hints": {
                "recent_endpoints": [{"url": "https://example.com/api/users"}],
                "parameters": [],
            },
            "finding_summaries": [
                {
                    "id": 7,
                    "title": "LLM-guided generic probe produced evidence",
                    "url": "https://example.com/download/file?attachmentId=1",
                }
            ],
        },
        hints.to_state(),
    )

    hypothesis_ids = [item["id"] for item in context["hypotheses"]]
    assert context["focus"][:3] == ["authorization_logic", "mass_assignment", "graphql"]
    assert hypothesis_ids[0] == "graphql-introspection-authz"
    assert "unauthorized-idor-followup" in hypothesis_ids
    assert "mass-assignment-followup" in hypothesis_ids


def test_inferred_graphql_is_not_labeled_as_user_requested() -> None:
    hints = infer_user_intent_hints("检测https://example.com及相关资产的漏洞，我已有相关授权")
    context = build_research_context(
        {
            "counts": {"assets": 2, "endpoints": 10, "findings": 0, "tool_runs": 2},
            "attack_surface_hints": {
                "recent_endpoints": [
                    {"url": "https://example.com/api/users"},
                    {"url": "https://example.com/graphql"},
                ],
                "parameters": [],
            },
            "finding_summaries": [],
        },
        hints.to_state(),
    )

    graphql_hypothesis = next(item for item in context["hypotheses"] if item["id"] == "graphql-introspection-authz")
    assert graphql_hypothesis["title"] == "GraphQL 入口可能暴露 introspection 或权限问题"
    assert graphql_hypothesis["evidence"]["requested_by_user"] is False


def test_bruteforce_requires_parameters_beyond_authorization() -> None:
    hints = infer_user_intent_hints("是的我有相关授权，对http://125.222.107.215:12424/进行爆破")

    assert hints.brute_force_requested is True
    assert hints.brute_force_authorized is True
    assert hints.brute_force_has_credentials is False
    assert hints.brute_force_allows_builtin_wordlist is False

    action = fallback_action_from_state(
        {
            "run_id": "r1",
            "target": "http://125.222.107.215:12424/",
            "user_intent_hints": hints.to_state(),
            "memory": {"counts": {"endpoints": 20, "findings": 1, "tool_runs": 5}},
            "llm_safe_context": {
                "attack_surface_hints": {
                    "recent_endpoints": [{"url": "http://125.222.107.215:12424/login"}]
                }
            },
        }
    )

    assert action.action == "ask_user"
    assert "登录入口或允许自动发现登录入口" in action.parameters["message"]
    assert "内置弱口令字典许可" in action.parameters["message"]


def test_agent_blocks_bruteforce_tool_until_parameters_are_complete(tmp_path: Path) -> None:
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
                    "target": "http://127.0.0.1:9/",
                    "authorization_ack": True,
                    "tool_name": "ctf_dirsearch",
                    "tool_input": {"url": "http://127.0.0.1:9/"},
                },
                "尝试先寻找登录入口。",
            )
        ]
    )

    result = run_agent_conversation(
        fake_planner,
        "是的我有相关授权，对http://127.0.0.1:9/进行爆破",
        config,
    )

    assert result.needs_input is True
    assert result.user_message is not None
    assert "弱口令测试还缺少必要参数" in result.user_message
    assert "ctf_dirsearch" not in result.user_message
    assert not (tmp_path / "runs").exists()


def test_agent_promotes_candidate_assets_before_active_testing(tmp_path: Path) -> None:
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        f"app:\n  runs_dir: {tmp_path / 'runs'}\n",
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    scope = build_scope("https://www.youdashidai.com", config.safety)
    record = create_run("https://www.youdashidai.com", config, scope=scope.to_dict())
    store = MemoryStore(record.db_path)
    store.insert_asset(
        run_id=record.run_id,
        host="crm.youdashidai.com",
        source="asset_discovery",
        scope_status="candidate",
    )
    fake_planner = FakePlanner(
        [
            AgentAction(
                "run_tool",
                {
                    "tool_name": "safe_scan",
                    "tool_input": {"url": "https://crm.youdashidai.com"},
                },
                "用户要求加入并依次测试，尝试测试 CRM。",
            ),
            AgentAction("finish", {"message": "done"}, "完成。"),
        ]
    )

    result = run_agent_conversation(
        fake_planner,
        "加入并依次测试",
        config,
        session_state=AgentSessionState(
            run_id=record.run_id,
            target="https://www.youdashidai.com",
            authorization_ack=True,
        ),
    )

    promoted = store.fetch_one(
        "SELECT scope_status FROM assets WHERE host = ?",
        ("crm.youdashidai.com",),
    )
    promoted_scope = scope_from_metadata_for_test(load_run(record.run_id, config))
    assert result.needs_input is False
    assert result.action_trace[0]["action"] == "promote_assets"
    assert promoted == {"scope_status": "in_scope"}
    assert classify_discovered_url("https://crm.youdashidai.com", promoted_scope) == AssetScopeStatus.IN_SCOPE


def test_fallback_tests_next_in_scope_subdomain_instead_of_reporting() -> None:
    action = fallback_action_from_state(
        {
            "run_id": "r1",
            "target": "https://www.youdashidai.com",
            "user_intent_hints": {
                "subdomain_testing_requested": True,
                "requested_focus": ["asset_discovery"],
            },
            "memory": {"counts": {"assets": 16, "endpoints": 60, "findings": 2, "tool_runs": 12}},
            "llm_safe_context": {
                "asset_hints": {
                    "in_scope_assets": [
                        {"host": "www.youdashidai.com"},
                        {"host": "oms.youdashidai.com"},
                        {"host": "imgs.youdashidai.com"},
                    ]
                },
                "finding_summaries": [
                    {
                        "id": 1,
                        "title": "Missing common security headers",
                        "url": "https://oms.youdashidai.com",
                    }
                ],
            },
        }
    )

    assert action.action == "run_tool"
    assert action.parameters["tool_name"] == "safe_scan"
    assert action.parameters["tool_input"]["url"] == "https://oms.youdashidai.com"


def test_fallback_honors_authorization_graphql_followup() -> None:
    action = fallback_action_from_state(
        {
            "run_id": "r1",
            "target": "https://example.com",
            "user_intent_hints": {
                "requested_focus": ["authorization_logic", "mass_assignment", "graphql"]
            },
            "memory": {"counts": {"endpoints": 12, "findings": 5, "tool_runs": 6}},
            "llm_safe_context": {
                "attack_surface_hints": {
                    "recent_endpoints": [
                        {"url": "https://example.com/api/users"},
                        {"url": "https://example.com/graphql"},
                    ]
                },
                "finding_summaries": [
                    {
                        "id": 1,
                        "title": "LLM-guided generic probe produced evidence",
                        "url": "https://example.com/download/file?attachmentId=1",
                    }
                ],
            },
        }
    )

    assert action.action == "run_tool"
    assert action.parameters["tool_name"] == "advanced_vuln_scan"
    assert action.parameters["tool_input"]["endpoint_urls"]
    assert "未授权访问或 GraphQL" in action.reasoning


def test_fallback_retries_business_logic_after_old_auth_profile_skip() -> None:
    action = fallback_action_from_state(
        {
            "run_id": "r1",
            "target": "https://example.com",
            "user_intent_hints": {},
            "memory": {"counts": {"endpoints": 149, "findings": 29, "tool_runs": 8}},
            "research_context": {
                "focus": ["authorization_logic", "upload", "ssti"],
                "continuation": {"should_continue": True},
            },
            "llm_safe_context": {
                "attack_surface_hints": {
                    "recent_endpoints": [
                        {"url": "https://example.com/api/users"},
                        {"url": "https://example.com/api/files"},
                    ]
                },
                "recent_tool_results": [
                    {
                        "tool": "business_logic",
                        "status": "skipped",
                        "error_type": "permission_denied",
                        "message": "business_logic requires at least two auth profiles.",
                    }
                ],
                "finding_summaries": [
                    {"id": 1, "title": "Potential file upload surface", "url": "https://example.com/api/files"}
                ],
            },
        }
    )

    assert action.action == "run_tool"
    assert action.parameters["tool_name"] == "business_logic"
    assert action.parameters["tool_input"] == {"url": "https://example.com", "endpoints": []}
    assert "单份认证抓包" in action.reasoning


def test_fallback_asks_for_context_for_mass_assignment_only() -> None:
    action = fallback_action_from_state(
        {
            "run_id": "r1",
            "target": "https://example.com",
            "user_intent_hints": {"requested_focus": ["mass_assignment"]},
            "memory": {"counts": {"endpoints": 12, "findings": 5, "tool_runs": 6}},
            "llm_safe_context": {"attack_surface_hints": {"recent_endpoints": []}},
        }
    )

    assert action.action == "ask_user"
    assert "Burp XML/HAR" in action.parameters["message"]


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


def test_summary_suggestions_only_use_llm_insights() -> None:
    report_data = {
        "endpoints": {"items": [{"url": "https://example.com/api/users"}]},
        "findings": {"items": [{"title": "Potential reflected XSS sink"}]},
        "failures_and_limitations": {
            "failed_tools": [
                {
                    "tool_name": "business_logic",
                    "error_type": "permission_denied",
                    "message": "missing auth",
                }
            ],
            "limitations": ["发现登录入口但缺少认证上下文"],
        },
    }

    assert build_next_step_suggestions(report_data, []) == []
    assert build_quick_replies(report_data) == []


def test_summary_suggestions_render_llm_insights() -> None:
    report_data = {
        "agent_insights": {
            "source": "llm_reflection",
            "next_steps": ["继续确认 resetScroll 的属性上下文是否可执行"],
            "hypotheses": ["keyword 参数反射已确认，应整理影响和修复建议"],
            "false_positive_adjustments": [],
        }
    }

    suggestions = build_next_step_suggestions(report_data, [])
    replies = build_quick_replies(report_data)

    assert suggestions[0] == "继续确认 resetScroll 的属性上下文是否可执行"
    assert any("keyword 参数反射已确认" in item for item in suggestions)
    assert replies == []


def test_quick_replies_require_explicit_llm_output() -> None:
    report_data = {
        "agent_insights": {
            "source": "llm_reflection",
            "next_steps": ["生成报告并整理证据"],
            "quick_replies": ["继续确认属性上下文", "导入认证 HAR 后测越权"],
        }
    }

    replies = build_quick_replies(report_data)

    assert replies == ["继续确认属性上下文", "导入认证 HAR 后测越权"]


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


def test_vulnerability_hunt_intent_upgrades_scan_depth() -> None:
    hints = infer_user_intent_hints("我已有http://example.com/#/login的授权，帮我找出其中的漏洞")
    parameters = apply_intent_overrides(
        {"target": "http://example.com/#/login", "authorization_ack": True},
        hints,
    )

    assert parameters["target"] == "http://example.com/"
    assert parameters["intent_strategy"] == "evidence_driven_vulnerability_hunt"
    assert parameters["preferred_depth"] == "deep"
    assert parameters["planning_style"] == "llm_led_feature_hypothesis"
    assert "suggested_tool_sequence" not in parameters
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
    state_after_business_logic = fake_planner.messages[3]["state"]
    assert state_after_business_logic["last_result"]["tool"] == "business_logic"
    assert state_after_business_logic["last_result"]["status"] == "ok"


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


def test_related_asset_request_does_not_override_llm_tool_choice(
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
                "  sources: [crtsh]",
                "  max_results: 5",
                "",
            ]
        ),
        encoding="utf-8",
    )
    config = load_config(config_path, project_root=tmp_path)
    first_planner = FakePlanner(
        [
            AgentAction("init_run", {"target": "https://www.wifi.com", "authorization_ack": True}, "创建 run。"),
            AgentAction("finish", {"message": "先完成"}, "阶段性完成。"),
        ]
    )
    first = run_agent_conversation(
        first_planner,
        "我已有 https://www.wifi.com 的授权，请先扫描",
        config,
    )
    assert first.run_result is not None

    monkeypatch.setattr(
        asset_discovery,
        "http_get",
        lambda *args, **kwargs: '[{"name_value": "shop.wifi.com"}]',
    )
    followup_planner = FakePlanner(
        [
            AgentAction(
                "run_tool",
                {"tool_name": "tls_probe", "tool_input": {"url": "https://www.wifi.com"}},
                "用户询问其他相关资产，先从 TLS SAN 里找域名。",
            ),
            AgentAction("generate_report", {}, "生成报告。"),
        ]
    )

    second = run_agent_conversation(
        followup_planner,
        "其他相关资产的问题呢",
        config,
        session_state=first.session_state,
    )

    assert second.run_result is not None
    assert second.session_state is not None
    assert second.session_state.last_result["tool"] == "tls_probe"
    trace_tool = second.action_trace[0]["parameters"]["tool_name"]
    assert trace_tool == "tls_probe"


def test_related_asset_intent_builds_asset_expansion_hypothesis() -> None:
    hints = infer_user_intent_hints("其他相关资产的问题呢")
    context = build_research_context(
        {"counts": {"assets": 2, "endpoints": 5, "findings": 1, "tool_runs": 4}},
        hints.to_state(),
    )

    assert hints.wants_asset_discovery is True
    assert "asset_discovery" in context["focus"]
    assert context["hypotheses"][0]["id"] == "asset-expansion-requested"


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


def test_feature_map_extracts_business_functions_from_endpoints() -> None:
    features = build_feature_map(
        {
            "attack_surface_hints": {
                "recent_endpoints": [
                    {"method": "GET", "url": "https://example.com/api/user/profile?id=1", "source": "crawl"},
                    {"method": "POST", "url": "https://example.com/upload/avatar", "source": "crawl"},
                    {"method": "GET", "url": "https://example.com/search?q=test", "source": "crawl"},
                ],
                "parameters": [{"name": "id"}, {"name": "q"}],
            }
        }
    )

    categories = {item["category"] for item in features}
    assert "account" in categories or "api" in categories
    assert "file_transfer" in categories
    assert "search" in categories
    assert any("id" in item["parameters"] or "q" in item["parameters"] for item in features)


def test_feature_map_includes_semantic_evidence_in_description() -> None:
    url = "https://example.com/api/user/profile?id=1"
    features = build_feature_map(
        {
            "attack_surface_hints": {
                "recent_endpoints": [{"method": "GET", "url": url, "source": "crawl"}],
                "parameters": [{"name": "id"}],
            },
            "semantic_hints": {
                "pages": [{"url": url, "title": "用户资料中心", "source": "web_probe"}],
                "controls": [{"url": url, "text": "保存资料", "source": "crawl_summary"}],
                "forms": [
                    {
                        "method": "POST",
                        "url": url,
                        "fields": [{"name": "mobile", "label": "手机号", "inferred_type": "string"}],
                        "buttons": ["提交"],
                    }
                ],
                "js_api_contexts": [
                    {
                        "url": url,
                        "source": "https://example.com/static/app.js",
                        "call": "fetch",
                        "snippet": "fetch('/api/user/profile?id=1')",
                    }
                ],
                "response_schemas": [
                    {
                        "url": url,
                        "schema": {
                            "field_paths": ["$.data.mobile", "$.data.userId"],
                            "sensitive_field_hints": ["$.data.mobile"],
                        },
                    }
                ],
            },
        }
    )

    account = next(item for item in features if item["category"] in {"account", "api"})

    assert "用户资料中心" in account["description"]
    assert "保存资料" in account["description"]
    assert "mobile" in account["parameters"]
    assert account["semantic_evidence"]["js_contexts"][0]["call"] == "fetch"
    assert "$.data.mobile" in account["semantic_evidence"]["sensitive_field_hints"]


def test_research_context_prioritizes_feature_hypotheses() -> None:
    context = build_research_context(
        {
            "counts": {"assets": 1, "endpoints": 3, "findings": 0, "tool_runs": 1},
            "attack_surface_hints": {
                "recent_endpoints": [
                    {"method": "GET", "url": "https://example.com/user/profile?id=1", "source": "crawl"},
                    {"method": "GET", "url": "https://example.com/api/orders?orderId=1", "source": "crawl"},
                ],
                "parameters": [{"name": "id"}, {"name": "orderId"}],
            },
            "feature_map": [
                {
                    "feature_id": "feature-account-user-1",
                    "name": "用户中心",
                    "category": "account",
                    "confidence": 0.86,
                    "evidence": ["发现 endpoint: GET https://example.com/user/profile?id=1"],
                    "endpoints": [{"method": "GET", "url": "https://example.com/user/profile?id=1", "source": "crawl"}],
                    "parameters": ["id"],
                    "auth_required_guess": True,
                    "state_changing_guess": False,
                }
            ],
        },
        infer_user_intent_hints("我有授权，请根据功能点深入找漏洞").to_state(),
    )

    assert context["feature_map"]
    assert context["feature_hypotheses"]
    assert context["feature_hypotheses"][0]["evidence"]["feature_id"] == "feature-account-user-1"
    assert "功能点" in context["feature_hypotheses"][0]["title"]


def test_fallback_uses_feature_hypothesis_before_report() -> None:
    action = fallback_action_from_state(
        {
            "run_id": "r1",
            "target": "https://example.com",
            "user_intent_hints": {},
            "memory": {"counts": {"endpoints": 5, "findings": 2, "tool_runs": 8}},
            "research_context": {
                "feature_hypotheses": [
                    {
                        "title": "功能点「用户中心」可能存在认证或越权边界问题",
                        "suggested_tools": ["business_logic", "advanced_vuln_scan"],
                        "evidence": {
                            "feature_id": "feature-account-user-1",
                            "feature_name": "用户中心",
                            "endpoints": [
                                {"method": "GET", "url": "https://example.com/user/profile?id=1", "source": "crawl"}
                            ],
                            "parameters": ["id"],
                        },
                    }
                ]
            },
            "llm_safe_context": {"finding_summaries": [{"id": 1, "title": "Missing headers", "url": "https://example.com"}]},
        }
    )

    assert action.action == "run_tool"
    assert action.parameters["tool_name"] == "business_logic"
    assert "用户中心" in action.reasoning
    assert "输出格式异常" not in action.reasoning


def test_fallback_requested_focus_precedes_generic_feature_hypothesis() -> None:
    action = fallback_action_from_state(
        {
            "run_id": "r1",
            "target": "https://example.com",
            "user_intent_hints": {"requested_focus": ["authorization_logic", "graphql"]},
            "memory": {"counts": {"endpoints": 8, "findings": 1, "tool_runs": 6}},
            "research_context": {
                "feature_hypotheses": [
                    {
                        "title": "功能点「参数化接口」可能存在 API 未授权或参数边界问题",
                        "suggested_tools": ["business_logic", "advanced_vuln_scan"],
                        "evidence": {
                            "feature_id": "feature-parameters",
                            "feature_name": "参数化接口",
                            "endpoints": [],
                            "parameters": ["id"],
                        },
                    }
                ]
            },
            "llm_safe_context": {
                "attack_surface_hints": {
                    "recent_endpoints": [{"url": "https://example.com/graphql"}]
                },
                "finding_summaries": [
                    {"id": 1, "title": "Existing finding", "url": "https://example.com/graphql"}
                ],
            },
        }
    )

    assert action.action == "run_tool"
    assert action.parameters["tool_name"] == "advanced_vuln_scan"
    assert "参数化接口" not in action.reasoning
    assert "输出格式异常" not in action.reasoning


def test_fallback_existing_finding_precedes_generic_feature_hypothesis() -> None:
    action = fallback_action_from_state(
        {
            "run_id": "r1",
            "target": "https://example.com",
            "user_intent_hints": {},
            "memory": {"counts": {"endpoints": 8, "findings": 1, "tool_runs": 6}},
            "research_context": {
                "feature_hypotheses": [
                    {
                        "title": "功能点「参数化接口」可能存在 API 未授权或参数边界问题",
                        "suggested_tools": ["business_logic", "advanced_vuln_scan"],
                        "evidence": {
                            "feature_id": "feature-parameters",
                            "feature_name": "参数化接口",
                            "endpoints": [],
                            "parameters": ["id"],
                        },
                    }
                ]
            },
            "llm_safe_context": {
                "finding_summaries": [
                    {
                        "id": 1,
                        "title": "Potential reflected XSS sink",
                        "url": "https://example.com/search?q=test",
                    }
                ],
            },
        }
    )

    assert action.action == "run_tool"
    assert action.parameters["tool_name"] == "llm_payload_probe"
    assert "参数化接口" not in action.reasoning
    assert "输出格式异常" not in action.reasoning
