# Vuln Agent

`vuln-agent` is a Python command-line agent for authorized vulnerability discovery.

The current implementation covers stages 0, 1, 2, and 3 of the development plan:

- Project package skeleton.
- Typer-based CLI.
- YAML configuration loading.
- Per-scan run directory creation.
- Metadata and config snapshot files for each run.
- LLM client configuration and connectivity test command.
- Stage 1 safety boundaries: target normalization, scope generation, risk policy, and request rate limit metadata.
- Stage 2 SQLite memory: per-run `run.db` with runs, targets, assets, endpoints, parameters, tool runs, observations, findings, and artifacts.
- Stage 3 tool framework: registry, unified executor, safety preflight, structured errors, artifacts, and database-backed tool runs.

## Quick Start

```bash
python -m vuln_agent scan https://example.com --authorized
python -m vuln_agent llm-test
python -m vuln_agent resume <run_id>
python -m vuln_agent asset-scope <run_id> <asset_id> in_scope
python -m vuln_agent tool-run <run_id> echo_discovery '{"host":"api.example.com"}'
python -m vuln_agent report <run_id>
python -m vuln_agent tools
```

Only scan targets that you own or are explicitly authorized to test.

## Safety Scope

`scan` initializes a run only after authorization confirmation and records a safety scope in
`runs/<run_id>/metadata.json` and `runs/<run_id>/run.db`.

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

## Run Memory

Each initialized run contains:

```text
runs/<run_id>/
  artifacts/
  metadata.json
  config.snapshot.json
  run.db
```

`run.db` is a SQLite database. It stores the initial run and target immediately. The memory layer can
append discovered assets, endpoints, parameters, tool outputs, observations, findings, and artifact
references. Findings and artifacts can be linked back to the endpoint and tool run that produced
them, and artifacts can also be linked to findings as evidence.

Use `resume` to query the latest run status by `run_id`. It reads the current status from `run.db`
when available.

Discovered assets can be saved as `candidate` and later promoted or excluded:

```bash
python -m vuln_agent asset-scope <run_id> <asset_id> in_scope
python -m vuln_agent asset-scope <run_id> <asset_id> out_of_scope
```

## Tool Framework

Stage 3 adds a tool registry and executor. `python -m vuln_agent tools` lists registered tools with
their risk level, approval requirement, and active-scope requirement.

Tool calls use the executor so every result is written to `tool_runs`. Stdout/stderr artifacts are
saved under `runs/<run_id>/artifacts/tool_runs/` when present, and structured outputs can populate
assets, endpoints, observations, and findings.

```bash
python -m vuln_agent tool-run <run_id> echo_discovery '{"host":"api.example.com","scheme":"https"}'
```

The current built-in tools are stage scaffolding:

- `echo_discovery`: passive discovery placeholder that emits an asset and observation.
- `active_scope_check`: active placeholder that requires approval and an in-scope URL.
- `failing_tool`: test adapter for standard error handling.
