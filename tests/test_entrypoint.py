from vuln_agent.entrypoint import normalize_argv


def test_entrypoint_without_args_starts_agent() -> None:
    assert normalize_argv(["vuln-agent.py"]) == ["vuln-agent.py", "agent"]


def test_entrypoint_with_natural_language_message_uses_agent() -> None:
    assert normalize_argv(["vuln-agent.py", "我确认授权，测试 https://example.com"]) == [
        "vuln-agent.py",
        "agent",
        "我确认授权，测试 https://example.com",
    ]


def test_entrypoint_keeps_internal_cli_commands() -> None:
    assert normalize_argv(["vuln-agent.py", "tools"]) == ["vuln-agent.py", "tools"]
    assert normalize_argv(["vuln-agent.py", "--help"]) == ["vuln-agent.py", "--help"]
