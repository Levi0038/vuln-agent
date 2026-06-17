# Vuln Agent

`vuln-agent` is a Python command-line agent for authorized vulnerability discovery.

The current implementation covers stage 0 of the development plan:

- Project package skeleton.
- Typer-based CLI.
- YAML configuration loading.
- Per-scan run directory creation.
- Metadata and config snapshot files for each run.
- LLM client configuration and connectivity test command.

## Quick Start

```bash
python -m vuln_agent scan https://example.com --authorized
python -m vuln_agent llm-test
python -m vuln_agent resume <run_id>
python -m vuln_agent report <run_id>
python -m vuln_agent tools
```

Only scan targets that you own or are explicitly authorized to test.

## LLM API Configuration

Store API keys in `.env`, not in `config.yaml`. `.env` is ignored by git.

The default `config.yaml` reads the LLM provider settings from `.env`:

```yaml
llm:
  provider: ${LLM_PROVIDER}
  model: ${LLM_MODEL}
  api_key: ${LLM_API_KEY}
  base_url: ${LLM_BASE_URL}
```

Create a local `.env` from `.env.example` and set values there:

```env
LLM_PROVIDER=openai
LLM_MODEL=gpt-5.5
LLM_API_KEY=your_api_key
LLM_BASE_URL=https://api.openai.com/v1
```

Use `python -m vuln_agent llm-test` to verify the API connection.
