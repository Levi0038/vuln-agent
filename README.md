# Vuln Agent

`vuln-agent` is a Python command-line agent for authorized vulnerability discovery.

The current implementation covers stages 0, 1, 2, 3, 4, 5, 6, and 7 of the development plan:

- Project package skeleton.
- Typer-based CLI.
- YAML configuration loading.
- Per-scan run directory creation.
- Metadata and config snapshot files for each run.
- LLM client configuration and connectivity test command.
- Stage 1 safety boundaries: target normalization, scope generation, risk policy, and request rate limit metadata.
- Stage 2 SQLite memory: per-run `run.db` with runs, targets, assets, endpoints, parameters, tool runs, observations, findings, and artifacts.
- Stage 3 tool framework: registry, unified executor, safety preflight, structured errors, artifacts, and database-backed tool runs.
- Stage 4 basic reconnaissance: HTTP probing, DNS resolution, robots.txt, sitemap.xml, TLS certificate metadata, and optional httpx/nmap adapters.
- Stage 5 crawling and attack surface modeling: page link/form/script extraction, same-origin JavaScript API extraction, Swagger/OpenAPI probing, optional katana/Playwright crawling, parameter extraction, and high-value endpoint classification.
- Stage 6 low-risk vulnerability checks: YAML exposure rules, safe active scanning, evidence-backed findings, missing header checks, CORS checks, open redirect screening, and JavaScript secret screening.
- Stage 7 nuclei integration: ProjectDiscovery nuclei adapter, selected tags/templates, rate limiting, JSONL parsing, raw artifact storage, and unified findings.

## Quick Start

```bash
python -m vuln_agent scan https://example.com --authorized
python -m vuln_agent llm-test
python -m vuln_agent resume <run_id>
python -m vuln_agent recon <run_id>
python -m vuln_agent recon <run_id> --external-tools
python -m vuln_agent crawl <run_id>
python -m vuln_agent crawl <run_id> --external-tools
python -m vuln_agent surface <run_id>
python -m vuln_agent safe-scan <run_id> --approved
python -m vuln_agent nuclei-scan <run_id> --approved
python -m vuln_agent asset-scope <run_id> <asset_id> in_scope
python -m vuln_agent tool-run <run_id> web_probe '{"url":"https://example.com"}'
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

Stage 4 built-in reconnaissance tools:

- `web_probe`: fetches a URL and stores status code, title, server, content type, headers, asset, endpoint, and observation.
- `dns_probe`: resolves host A/AAAA records, records CNAME when available, and queries MX records through `nslookup` when present.
- `robots_probe`: fetches `robots.txt` and stores allow/disallow/sitemap directives.
- `sitemap_probe`: fetches `sitemap.xml` and stores listed URLs as endpoints.
- `tls_probe`: collects HTTPS certificate subject, issuer, SAN, and validity metadata.
- `pd_httpx`: calls ProjectDiscovery `httpx` when installed and parses JSON output.
- `nmap`: calls `nmap` when installed and parses XML output for open ports and services.
- `site_crawl`: fetches a page and extracts links, forms, scripts, API-looking paths, and parameters.
- `swagger_probe`: probes common Swagger/OpenAPI paths such as `/openapi.json`, `/swagger.json`, and `/v3/api-docs`.
- `playwright_crawl`: optionally renders a page with Playwright and extracts dynamic links, forms, scripts, API paths, and parameters.
- `katana`: calls ProjectDiscovery `katana` when installed and parses JSONL crawl output.
- `safe_scan`: runs low-risk exposure and misconfiguration checks and stores findings with evidence.
- `nuclei`: calls ProjectDiscovery `nuclei` with selected tags/templates and parses JSONL findings.

You can run the stage 4 tool bundle for a run:

```bash
python -m vuln_agent recon <run_id>
python -m vuln_agent recon <run_id> --external-tools
```

Or call a single tool:

```bash
python -m vuln_agent tool-run <run_id> web_probe '{"url":"https://example.com"}'
python -m vuln_agent tool-run <run_id> site_crawl '{"url":"https://example.com"}'
python -m vuln_agent tool-run <run_id> swagger_probe '{"url":"https://example.com"}'
python -m vuln_agent tool-run <run_id> playwright_crawl '{"url":"https://example.com"}'
python -m vuln_agent tool-run <run_id> katana '{"url":"https://example.com","depth":2}'
python -m vuln_agent tool-run <run_id> safe_scan '{"url":"https://example.com"}' --approved
python -m vuln_agent tool-run <run_id> nuclei '{"url":"https://example.com","tags":["exposure"]}' --approved
python -m vuln_agent tool-run <run_id> pd_httpx '{"url":"https://example.com"}'
python -m vuln_agent tool-run <run_id> nmap '{"target":"example.com","ports":"80,443"}'
```

Stage 5 attack surface commands:

```bash
python -m vuln_agent crawl <run_id>
python -m vuln_agent crawl <run_id> --external-tools
python -m vuln_agent surface <run_id>
```

`crawl` stores newly discovered endpoints and parameters in `endpoints` and `parameters`.
With `--external-tools`, it also runs katana, Swagger/OpenAPI probing, and the optional Playwright
crawler. If Playwright is not installed, `playwright_crawl` records a structured `tool_missing`
error and the rest of the crawl continues.
`surface` reads those tables and writes an `attack_surface` observation that groups high-value
entries such as auth, admin, API, upload, redirect, file, object id, debug, config, and JavaScript
surfaces.

## Low-Risk Safe Scan

Stage 6 adds a small YAML rule engine under `rules/` plus built-in low-risk checks. It can detect
common exposure and misconfiguration issues such as:

- exposed `.env`
- exposed `.git/HEAD`
- backup files
- directory listing
- Swagger/OpenAPI exposure
- Spring Actuator env exposure
- phpinfo/debug pages
- missing common security headers
- obvious CORS mistakes
- open redirect candidates
- sensitive-looking JavaScript tokens

Because these checks actively request target paths, the CLI requires explicit approval:

```bash
python -m vuln_agent safe-scan <run_id> --approved
```

Findings are stored in `findings` with severity, confidence, status, URL, and evidence JSON.

## Nuclei Integration

Stage 7 integrates ProjectDiscovery nuclei without running all templates by default. Before running
nuclei, the CLI builds a fingerprint from stored assets, endpoints, parameters, and observations,
then selects tags or concrete template files. The selection plan is stored as a
`nuclei_template_plan` observation so a run can explain why a template set was chosen.

```yaml
nuclei:
  templates: []
  tags:
    - exposure
    - misconfig
    - cve
  severity:
    - low
    - medium
    - high
    - critical
  rate_limit: 2
  max_targets: 100
  template_selection:
    enabled: true
    mapping_path: vuln_agent/data/nuclei_template_mapping.yaml
    templates_root: ""
    max_templates: 80
    max_tags: 20
    excluded_tags:
      - dos
      - fuzz
      - intrusive
      - bruteforce
```

When `templates_root` points to a local nuclei templates checkout, the selector parses template YAML
metadata and passes selected template paths to nuclei. Without a local index, it falls back to
fingerprint-selected tags such as `wordpress`, `spring`, `swagger`, `exposure`, or `misconfig`.

Run it explicitly with approval:

```bash
python -m vuln_agent nuclei-scan <run_id> --approved
```

The adapter saves nuclei JSONL stdout/stderr as tool artifacts and converts results into the unified
`findings` table.

Stage scaffolding tools are still available for framework tests:

- `echo_discovery`
- `active_scope_check`
- `failing_tool`
