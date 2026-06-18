# Vuln Agent

`vuln-agent` is a Python command-line agent for authorized vulnerability discovery.

The current implementation covers stages 0 and 1 of the development plan:

- Project package skeleton.
- Typer-based CLI.
- YAML configuration loading.
- Per-scan run directory creation.
- Metadata and config snapshot files for each run.
- LLM client configuration and connectivity test command.
- Stage 1 safety boundaries: target normalization, scope generation, risk policy, and request rate limit metadata.

## Quick Start

```bash
python -m vuln_agent scan https://example.com --authorized
python -m vuln_agent llm-test
python -m vuln_agent resume <run_id>
python -m vuln_agent report <run_id>
python -m vuln_agent tools
```

Only scan targets that you own or are explicitly authorized to test.

## Safety Scope

`scan` initializes a run only after authorization confirmation and records a safety scope in
`runs/<run_id>/metadata.json`.

```yaml
safety:
  require_authorization_ack: true
  discovery_mode: broad
  candidate_assets_enabled: true
  active_testing_requires_in_scope: true
  allow_passive: true
  allow_active: false
  allow_intrusive: false
  default_schemes:
    - https
    - http
  default_ports: []
  max_depth: null
  max_requests_per_second: 2
```

The initial boundary is intentionally broad for discovery. It records the authorized root target,
allows the root host plus subdomains as `in_scope`, and classifies newly discovered related assets
as `candidate` for later filtering instead of immediately discarding them. By default ports are not
restricted; set `default_ports` only when a run must be limited to specific ports. Active testing
must still require `in_scope` assets unless the user explicitly expands authorization.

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
