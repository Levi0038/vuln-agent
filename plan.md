# 漏洞挖掘 Agent 从 0 实现计划

## 1. 项目目标

本项目目标是实现一个 Python 命令行漏洞挖掘 agent。它应能在明确授权的目标范围内，自动完成目标输入、信息收集、攻击面建模、黑盒测试、结果验证、漏洞去重和报告生成。

设计重点不是做一个简单的大作业 demo，而是逐步构建一个可以在真实授权资产上发挥作用的安全测试工具。

核心原则：

- LLM 不直接充当漏洞扫描器，而是作为安全测试调度员、规划器、结果分析员和验证决策器。
- 真正的检测能力来自成熟工具、自研规则、登录态支持、验证闭环和证据链。
- 初始发现阶段不做过窄限制，优先收集资产；主动测试必须受二次筛选后的 scope、速率限制、风险等级和用户授权控制。
- 所有工具调用都应结构化记录，支持断点续扫和结果复现。

## 2. 推荐技术栈

基础框架：

- Python：主开发语言。
- Typer：命令行接口。
- Pydantic：工具输入输出 schema。
- SQLite + SQLModel/SQLAlchemy：记忆、扫描结果、工具运行记录。
- Rich：CLI 表格、进度条、日志展示。
- LangGraph：多步骤状态机、checkpoint、失败恢复。

安全测试工具：

- httpx：HTTP 存活探测、标题、状态码、技术指纹。
- katana：爬虫、端点发现、JS 路由发现。
- nuclei：模板化漏洞扫描。
- naabu/nmap：端口和服务识别，可选。
- Playwright：登录态、JS 渲染、复杂交互。
- OWASP ZAP：被动扫描、API 扫描和受控主动扫描，后续增强。

## 3. 总体架构

```text
Python CLI Agent
  |
  |-- Target Intake 目标输入与授权根确认
  |-- Planner 多步骤规划器
  |-- Tool Router 工具调用调度器
  |-- Memory 记忆与状态库
  |-- Analyzer 结果分析与假设生成
  |-- Verifier 二次验证与去重
  |-- Reporter 报告生成器
  |
External Tools:
  httpx / katana / nuclei / naabu / nmap / Playwright / ZAP / custom probes
```

建议目录结构：

```text
vuln_agent/
  cli.py
  config.py
  graph/
    states.py
    workflow.py
    nodes.py
  tools/
    base.py
    registry.py
    executor.py
    web_probe.py
    dns_probe.py
    katana.py
    httpx.py
    nuclei.py
    playwright_crawler.py
  memory/
    db.py
    models.py
    store.py
  safety/
    scope.py
    rate_limit.py
    approvals.py
  planning/
    planner.py
    policy.py
  analysis/
    attack_surface.py
    normalizer.py
    finding.py
    dedup.py
    confidence.py
    verifier.py
  reporting/
    markdown.py
    json_report.py
  rules/
    exposure/
    misconfig/
  artifacts/
tests/
pyproject.toml
README.md
```

## 4. 阶段 0：项目初始化

目标：搭建工程骨架。

开发任务：

- 创建 Python 项目结构。
- 配置 `pyproject.toml`。
- 配置 ruff、pytest、mypy 可选。
- 实现 Typer CLI。
- 加载 `config.yaml`。
- 创建 `runs/` 目录，每次扫描生成独立 run 目录。

建议 CLI：

```bash
vuln-agent scan https://target.com
vuln-agent resume <run_id>
vuln-agent report <run_id>
vuln-agent tools
```

验收标准：

- 能启动 CLI。
- 能创建一次扫描 run。
- 能生成本地运行目录。
- 能记录基础配置和目标信息。

## 5. 阶段 1：宽松发现边界与目标输入

目标：先建立授权根和发现策略，避免 agent 失控，同时避免在第一次信息收集前过早收窄攻击面。

开发模块：

```text
safety/scope.py
safety/rate_limit.py
safety/approvals.py
```

能力：

- 解析 URL、域名、IP、资产文件。
- 生成授权根 target 和宽松发现边界。
- 初始阶段不限制端口，`default_ports: []` 表示任意端口。
- 初始阶段不把新发现资产直接丢弃，而是分为 `in_scope`、`candidate`、`out_of_scope`。
- 主动测试只能对 `in_scope` 资产执行；`candidate` 资产必须经过二次筛选或用户确认后才能升级。
- 支持 passive、active、intrusive 三种风险等级。
- passive 默认允许。
- active 需要用户确认。
- intrusive 默认禁用，必须单独显式开启。

配置示例：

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

验收标准：

- 输入目标后能生成授权根、发现模式、候选资产策略和速率限制。
- 能判断 URL 是 `in_scope`、`candidate` 还是 `out_of_scope`。
- 第一次发现阶段可以记录 `candidate` 资产，但不能直接对其做主动漏洞测试。
- 高风险动作必须触发确认或拒绝。

## 6. 阶段 2：记忆数据库

目标：支持断点续扫、去重、结果追踪和证据链。

核心表：

```text
runs
targets
assets
endpoints
parameters
tool_runs
observations
findings
artifacts
```

优先字段：

```text
runs:
  id, target, status, started_at, finished_at, config_json

targets:
  id, run_id, raw_input, normalized_target, scope_json, discovery_mode

assets:
  id, run_id, host, ip, port, scheme, service, title, tech_json, scope_status, source

endpoints:
  id, run_id, method, url, status_code, source, discovered_at

parameters:
  id, endpoint_id, name, location, sample_value, inferred_type

tool_runs:
  id, run_id, tool_name, input_json, status, started_at, finished_at,
  stdout_path, stderr_path, parsed_json, error_type, retry_count

observations:
  id, run_id, source_tool, type, value_json, confidence

findings:
  id, run_id, title, severity, confidence, url, evidence_json, status

artifacts:
  id, run_id, type, path, description, created_at
```

验收标准：

- 每次工具调用都能落库。
- 扫描中断后能通过 run_id 查询历史状态。
- endpoint、finding、artifact 能互相关联。
- 能保存 `candidate` 资产，并支持后续二次筛选为 `in_scope` 或 `out_of_scope`。

## 7. 阶段 3：工具调用框架

目标：建立可控、可记录、可扩展的工具调用系统。

开发模块：

```text
tools/base.py
tools/registry.py
tools/executor.py
```

核心设计：

```python
class ToolSpec:
    name: str
    description: str
    risk_level: str
    timeout: int
    input_model: type
    output_model: type
    requires_approval: bool
```

每个 tool adapter 负责：

- 校验输入。
- 检查发现边界和主动测试 scope。
- 检查风险等级和授权。
- 执行命令或 Python 请求。
- 保存 stdout、stderr、原始 artifact。
- 解析为结构化结果。
- 失败时返回标准错误类型。

标准错误类型：

```text
timeout
network_error
parser_error
rate_limited
out_of_scope
tool_missing
permission_denied
unknown
```

验收标准：

- 可以注册工具。
- 可以列出工具。
- 可以调用工具。
- 工具结果结构化落库。
- 工具失败不会导致主流程崩溃。
- 发现类工具可以产出 `candidate` 资产；主动测试类工具只能消费 `in_scope` 资产。

## 8. 阶段 4：基础信息收集工具

目标：实现低风险、高价值的信息收集。

第一批自研工具：

- `web_probe`：请求首页，获取状态码、标题、server、headers。
- `dns_probe`：解析 A、CNAME、MX。
- `robots_probe`：读取 `robots.txt`。
- `sitemap_probe`：读取 `sitemap.xml`。
- `tls_probe`：证书和 TLS 基础信息。

第二批外部工具：

- `pd_httpx`：调用 ProjectDiscovery httpx。
- `naabu` 或 `nmap`：端口探测，可选。

验收标准：

- 输入一个 URL 后能判断存活状态。
- 能提取状态码、标题、关键 header、技术指纹。
- 能将资产信息写入 `assets` 和 `observations`。

## 9. 阶段 5：爬虫与攻击面建模

目标：发现端点、参数和高价值入口。

开发模块：

```text
tools/katana.py
tools/playwright_crawler.py
analysis/attack_surface.py
```

优先使用 katana，Playwright 用于 JS 渲染和登录后页面。

需要收集：

- URL。
- HTTP method。
- 参数名。
- 表单字段。
- JS 文件。
- API 路径。
- 登录入口。
- 管理入口。
- 上传入口。
- Swagger/OpenAPI 地址。

攻击面分类：

```text
auth
admin
api
upload
search
redirect
file
id_object
debug
config
```

验收标准：

- 能生成 endpoint 清单。
- 能提取 query/body/form 参数。
- 能标注高价值入口。
- 能把 endpoint 和参数保存到数据库。

## 10. 阶段 6：低风险漏洞检测

目标：先实现稳定、低风险、容易真实命中的检测能力。

优先检测项：

- `.git` 暴露。
- `.env` 暴露。
- 备份文件。
- 目录列表。
- Swagger 暴露。
- Actuator 暴露。
- phpinfo。
- 调试页面。
- 敏感 header 缺失。
- CORS 明显错误配置。
- 开放重定向初筛。
- 敏感 JS 信息泄露。

建议实现轻量规则引擎：

```yaml
id: exposed-env
name: Exposed .env file
risk_level: active
path: /.env
match:
  status: 200
  body_contains:
    - APP_KEY
    - DB_PASSWORD
severity: high
```

验收标准：

- 能加载本地 YAML 规则。
- 能对授权目标执行规则。
- 能保存证据。
- 能生成 finding。
- 在测试靶场上能发现至少几类暴露类问题。

## 11. 阶段 7：集成 nuclei

目标：引入成熟模板扫描能力。

开发模块：

```text
tools/nuclei.py
analysis/nuclei_parser.py
```

执行策略：

- 不默认全量跑 templates。
- 根据技术指纹选择模板。
- 先跑 exposures、misconfiguration、cves、default-logins 中低风险部分。
- 控制速率。
- 保存 nuclei JSONL 输出。
- 解析为统一 findings。

配置示例：

```yaml
nuclei:
  templates:
    - exposures/
    - misconfiguration/
    - cves/
  severity:
    - low
    - medium
    - high
    - critical
  rate_limit: 2
```

验收标准：

- 能检测 nuclei 是否安装。
- 能执行 nuclei。
- 能解析 JSONL 输出。
- 能将结果合并为统一 finding。
- 能保存原始 artifact。

## 12. 阶段 8：验证与去重

目标：降低误报，让报告可交付。

开发模块：

```text
analysis/finding.py
analysis/dedup.py
analysis/confidence.py
analysis/verifier.py
```

处理逻辑：

- 同 URL + 同漏洞类型去重。
- 同证据 hash 去重。
- 对 nuclei 和自研规则结果做二次请求验证。
- 无法验证则标记 probable。
- 有稳定证据则标记 confirmed。

finding 状态：

```text
confirmed
probable
informational
false_positive
```

置信度规则：

```text
confirmed:
  二次验证成功，有明确证据。

probable:
  工具命中，但证据不足或验证条件不完整。

informational:
  配置弱点、暴露信息或安全建议。

false_positive:
  用户标记或验证失败。
```

验收标准：

- 报告不直接堆工具输出。
- finding 有状态、证据、置信度。
- 重复发现会被合并。

## 13. 阶段 9：LangGraph 状态机

目标：让 agent 有可恢复、多步骤、自主错误处理的执行流程。

状态设计：

```text
INIT
SCOPE_CHECK
PASSIVE_RECON
ACTIVE_RECON
CRAWL
SURFACE_MODEL
SCAN_PLAN
SAFE_SCAN
VERIFY
TRIAGE
REPORT
DONE
ERROR_RECOVERY
```

每个节点只做一件事：

- `scope_node`：确认授权根、发现模式和主动测试边界。
- `recon_node`：调用信息收集工具。
- `crawl_node`：调用爬虫。
- `surface_node`：建立攻击面模型。
- `planning_node`：根据资产选择扫描策略。
- `scan_node`：执行扫描计划。
- `verify_node`：二次验证。
- `triage_node`：去重、定级、降噪。
- `report_node`：生成报告。

阶段结束自评问题：

- 发现了哪些新资产？
- endpoint 覆盖是否足够？
- 是否存在登录态？
- 哪些漏洞类型值得测？
- 哪些工具失败了？
- 是否需要降速或换策略？
- 是否触碰高风险动作？

验收标准：

- 一次完整扫描能按状态流转。
- 每个阶段状态可落库。
- 中断后可以 resume。
- 错误能进入 `ERROR_RECOVERY` 而不是直接崩溃。

## 14. 阶段 10：报告系统

目标：输出可阅读、可复现、可交付的报告。

输出格式：

- Markdown：人类阅读。
- JSON：机器处理。
- HTML：后续可选。

报告结构：

```text
扫描范围
运行配置
资产概览
端点统计
漏洞发现
证据
复现步骤
修复建议
工具运行记录
失败与限制
```

验收标准：

- 能通过 `vuln-agent report <run_id>` 重新生成报告。
- 报告能说明测了什么、发现什么、证据是什么、怎么修。
- 报告包含失败工具和未覆盖范围，避免制造虚假完整性。

## 15. 阶段 11：登录态与业务漏洞

目标：从扫描器包装器升级为真正的漏洞挖掘 agent。

能力：

- 支持 Cookie/Header 导入。
- 支持 Playwright 登录脚本。
- 支持两个普通账号做越权比较。
- 支持 API 请求重放。
- 支持参数变异。

重点检测：

- IDOR。
- 水平越权。
- 垂直越权。
- 未授权 API。
- Mass Assignment。
- 敏感信息泄露。

建议输入：

```yaml
auth:
  profiles:
    user_a:
      headers:
        Cookie: "session=..."
    user_b:
      headers:
        Cookie: "session=..."
```

验收标准：

- 给两个测试账号时，agent 能对相同接口做身份差异比较。
- 能识别响应差异。
- 能把疑似越权结果标记为 probable 或 confirmed。
- 不默认执行破坏性修改操作。

## 16. 阶段 12：持续增强

后续增强方向：

- ZAP passive scan。
- ZAP 受控 active scan。
- OpenAPI/Swagger 导入。
- JS API 提取。
- 历史扫描对比。
- 误报反馈记忆。
- 插件系统。
- 多目标批量扫描。
- Web UI。
- 多 agent 并行。
- CI/CD 安全巡检模式。

## 17. 推荐开发顺序

最推荐按以下顺序推进：

```text
1. CLI + run 目录
2. 宽松发现边界和候选资产机制
3. SQLite 记忆库
4. ToolSpec 工具框架
5. web_probe 基础探测
6. katana/httpx 集成
7. endpoint 存储与攻击面分类
8. 自研低风险规则
9. nuclei 集成
10. finding 去重与验证
11. Markdown/JSON 报告
12. LangGraph 状态机接管流程
13. 登录态与越权检测
```

这个顺序的重点是每一步都能运行、能验收、能沉淀能力。不要一开始就做复杂多 agent。先把工具、数据、证据链和风险控制打牢，再让 LLM 和 LangGraph 接管规划与调度。

## 18. 第一版 MVP 定义

第一版只需要做到：

- 输入单个授权 URL。
- 自动生成授权根和宽松发现边界。
- 自动执行基础探测。
- 自动爬取 endpoint。
- 自动执行低风险暴露检测。
- 自动调用 nuclei 精选模板。
- 自动去重和保存证据。
- 输出 Markdown 和 JSON 报告。
- 支持 resume。

MVP 不包含：

- 未授权候选资产自动升级为主动测试目标。
- 破坏性 payload。
- 自动利用。
- 默认爆破。
- 大规模并发扫描。
- 无确认的 intrusive 检测。

## 19. 实用性的关键判断

这个项目能否真正检测到漏洞，核心不取决于 prompt 是否复杂，而取决于：

- 攻击面发现是否足够完整。
- 工具调用是否稳定。
- 规则和模板是否高质量。
- 是否支持登录态。
- 是否支持多身份对比。
- 是否保存可复现证据。
- 是否能降低误报。
- 是否能从失败中恢复。

最终目标应该是先做成一个高覆盖、低误报、可恢复、可出证据的黑盒安全测试 agent，再逐步增强业务漏洞能力。
