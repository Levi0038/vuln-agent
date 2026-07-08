# vuln-agent

`vuln-agent` 是一个用于授权安全测试的命令行 Agent。它的重点不是把一批扫描器按固定顺序串起来，而是让 LLM 根据目标、已发现的攻击面、工具结果和失败信息，自己判断下一步要做什么。

项目当前采用“功能点研究”思路：先从页面、接口、参数、抓包和资产信息中整理出站点功能点，再围绕具体功能提出假设，设计低风险实验，调用工具验证，最后把证据写入报告。

## 适用场景

这个工具适合在已有授权的前提下做 Web 资产初步安全评估，例如：

- 对一个域名或 IP 做低风险信息收集和攻击面建模。
- 导入 Burp XML、HAR 或原始 HTTP 请求，继续做认证态和去认证态对比。
- 对已发现的 API、上传、登录、用户中心、搜索等功能点做有依据的验证。
- 汇总 Markdown 和 JSON 报告，保留每次工具调用、失败原因和发现证据。

不适合的场景：

- 未授权目标测试。
- 破坏性测试、批量爆破、口令喷洒或高强度 fuzz。
- 需要人工判断业务影响的深度渗透测试。它可以提供线索，但不能替代人工复核。

## 核心设计

系统由五层组成：

- 对话入口：`python vuln-agent.py` 或 `python -m vuln_agent agent` 接收自然语言任务。
- LLM 推理核心：`vuln_agent/agent/planner.py` 负责输出结构化 action JSON。
- Agent 执行器：`vuln_agent/agent/runner.py` 负责会话状态、安全护栏、工具调用和报告生成。
- 记忆库：SQLite 保存 runs、assets、endpoints、parameters、tool_runs、observations、findings、artifacts 和人工反馈。
- 工具注册表：统一管理信息收集、爬取、payload probe、业务逻辑重放、外部工具和插件工具。

LLM 能选择的动作包括：

- `init_run`
- `import_openapi`
- `import_traffic`
- `promote_assets`
- `run_tool`
- `run_workflow`
- `reflect`
- `generate_report`
- `compare_history`
- `finish`

正常路径下，程序不会再把用户意图强行改写成固定工具顺序。Python 侧主要保留安全护栏，例如授权确认、候选资产作用域提升、弱口令测试参数完整性和破坏性方法拦截。

## 功能点研究流

`vuln_agent/analysis/feature_map.py` 会从已有证据中提炼功能点，例如：

- 认证入口
- 用户中心
- 管理后台
- 接口服务
- 文件传输
- 搜索筛选
- 业务表单
- 订单/交易

`vuln_agent/analysis/research.py` 再把功能点转成可验证假设。比如发现 `/user/profile?id=1` 后，Agent 会倾向于验证认证边界、IDOR 或未授权访问；发现 `/upload/avatar` 后，会优先考虑上传路径、文件类型和访问权限；发现搜索参数时，才会考虑低风险 marker probe。

这样做的目的很直接：减少“模板化扫一遍”的噪声，让每次工具调用都能回答“为什么现在要做这个实验”。

## 安装

建议使用 Python 3.11 或更高版本。

```bash
pip install -e ".[dev]"
```

配置 `.env`：

```env
LLM_PROVIDER=openai
LLM_MODEL=gpt-5.5
LLM_API_KEY=your_api_key
LLM_BASE_URL=https://api.openai.com/v1
```

检查 LLM 配置：

```bash
python -m vuln_agent llm-test
```

## 运行方式

交互式运行：

```bash
python vuln-agent.py
```

直接传入任务：

```bash
python vuln-agent.py "我确认对 https://example.com 有授权，请做一次标准安全测试并生成报告"
```

模块方式：

```bash
python -m vuln_agent agent "我确认对 https://example.com 有授权，重点看 API 和越权问题"
```

如果没有明确授权表达，Agent 会先追问，不会创建 run。

## 典型示例

### 示例一：公开站点低风险测试

```bash
python vuln-agent.py "我确认对 https://example.com 有授权，请做标准测试，发现功能点后继续低风险验证"
```

Agent 会先建立 run，随后根据上下文选择 `web_probe`、`site_crawl`、`safe_scan`、`advanced_vuln_scan` 或其他工具。每轮结果会写入 SQLite 记忆库。

### 示例二：导入 Burp 或 HAR 流量

```bash
python -m vuln_agent traffic-import <run_id> .\traffic.har
python vuln-agent.py "继续 <run_id>，用导入的认证流量检查未授权访问和水平越权"
```

导入后，系统会保存 endpoint、query/body 参数和可重放请求模板。`business_logic` 可以用这些请求做认证态与去认证态对比；如果要做跨账号 IDOR，建议提供第二份测试账号流量。

### 示例三：候选子域名加入作用域

```text
加入并依次测试
```

当 `asset_discovery` 发现的子域名还处于 candidate 状态时，Agent 不会直接主动测试。用户确认授权后，`promote_assets` 会把指定候选资产写入 active scope，再继续后续工具调用。

## 常用命令

```bash
python vuln-agent.py tools
python vuln-agent.py llm-test
python -m vuln_agent scan https://example.com --authorized
python -m vuln_agent agent-run <run_id> --approved --external-tools --nuclei
python -m vuln_agent tool-run <run_id> advanced_vuln_scan "{\"url\":\"https://example.com\"}" --approved
python -m vuln_agent openapi-import <run_id> .\openapi.yaml
python -m vuln_agent traffic-import <run_id> .\request.http
python -m vuln_agent report <run_id>
python -m vuln_agent compare <run_id> --baseline-run-id <old_run_id>
python -m vuln_agent finding-feedback <run_id> <finding_id> false_positive --note "人工复核误报"
```

## 工具能力

内置工具主要分为几类：

- 基础探测：`web_probe`、`dns_probe`、`tls_probe`、`robots_probe`、`sitemap_probe`
- 爬取与接口发现：`site_crawl`、`playwright_crawl`、`katana`、`swagger_probe`
- 资产扩展：`asset_discovery`，其中 OneForAll 负责枚举候选子域名，ksubdomain 可对候选子域名做 DNS 验证。默认会优先查找 `D:/ctf/tools/信息收集/OneForAll-0.4.5（子域名）/oneforall.py` 和 `D:/ctf/tools/信息收集/KSubdomain-v2.4.0-windows-amd64/ksubdomain.exe`
- 低风险漏洞验证：`safe_scan`、`advanced_vuln_scan`
- LLM 设计 payload：`llm_payload_probe`
- 业务逻辑重放：`business_logic`
- 外部工具适配：`pd_httpx`、`port_scan`、`nmap`、`nuclei`
- 插件工具：默认加载 `plugins/` 下的工具

`port_scan` 是组合端口扫描工具：优先调用 masscan 快速发现开放端口，再把开放端口交给 nmap 做服务和版本识别；如果 masscan 不可用，会自动降级为 nmap 扫描。扫描结果会统一写入 `assets` 和 `observations`，供后续 LLM 判断 SSH、数据库、RDP、RPC 等非 Web 服务风险。默认 masscan 路径为 `D:/ctf/tools/信息收集/masscan-master/bin/masscan.exe`。

外部工具没有安装时，系统会把失败记录到 `tool_runs` 和报告中，不会让整个任务直接崩溃。

## 认证与业务逻辑测试

可以在 `config.yaml` 中配置认证身份：

```yaml
auth:
  profiles:
    user_a:
      role: user
      headers:
        Cookie: "session=..."
    user_b:
      role: user
      headers:
        Cookie: "session=..."
  allow_unsafe_methods: false
  parameter_mutation:
    enabled: true
    max_mutations_per_endpoint: 3
```

也可以导入抓包请求。系统会从导入请求中提取 headers、body、参数和 token 线索，后续重放时尽量复用真实请求结构。

## 输出文件

运行产物默认在：

```text
runs/<run_id>/
  artifacts/
  metadata.json
  config.snapshot.json
  run.db
  report.md
  report.json
```

报告包含：

- 扫描范围
- 资产和端点统计
- 功能点研究
- finding 详情
- LLM 生成的验证假设
- 工具运行记录
- 失败与限制
- 后续建议

## 插件机制

插件是普通 Python 文件，可以暴露 `register_tools(registry)` 或 `get_tools()`。项目启动时会加载内置 `plugins/` 目录，也可以通过 `VULN_AGENT_PLUGIN_PATH` 增加自定义目录。

```python
from vuln_agent.safety import RiskLevel
from vuln_agent.tools.base import BaseTool, ToolCallContext, ToolResult, ToolSpec


class DemoTool(BaseTool):
    spec = ToolSpec(
        name="demo_tool",
        description="Demo plugin tool.",
        risk_level=RiskLevel.PASSIVE,
        timeout_seconds=5,
    )

    def run(self, tool_input: dict, context: ToolCallContext) -> ToolResult:
        return ToolResult.ok(
            output={
                "observations": [
                    {"type": "demo", "value": {"ok": True}, "confidence": 1.0}
                ]
            }
        )


def register_tools(registry):
    registry.register(DemoTool())
```

插件工具会走同一套风险策略、作用域判断、错误隔离和结构化落库。

## 安全边界

默认策略写在 `config.yaml`：

- `require_authorization_ack: true`
- `allow_active: false`
- `allow_intrusive: false`
- `active_testing_requires_in_scope: true`
- `max_requests_per_second: 2`

对话式 Agent 会在运行时结合用户话术和会话状态判断授权。弱口令、口令喷洒等高影响测试即使用户说“有授权”，也必须补充登录入口、账号字典、密码字典和低速率约束，否则会被拦截。

## 测试

运行全部测试：

```bash
python -m pytest -q
```

当前测试覆盖：

- LLM action JSON 解析和修复
- 授权门控
- 功能点地图和研究上下文
- 候选资产作用域提升
- Burp/HAR/原始请求导入
- business_logic 单账号和双账号重放
- safe_scan、advanced_vuln_scan、llm_payload_probe
- 插件加载和工具落库
- 报告生成与失败过滤
- LangGraph 工作流

最近一次完整回归结果为 `159 passed`。

## 项目结构

```text
vuln_agent/
  agent/          LLM planner、runner、intent hints
  analysis/       攻击面、功能点、研究假设、报告前处理
  graph/          LangGraph 工作流
  memory/         SQLite schema 和读写封装
  reporting/      Markdown/JSON 报告
  safety/         授权、作用域、风险策略、限速
  tools/          工具抽象、注册表、执行器和内置工具
plugins/          本地插件工具
rules/            低风险规则
tests/            pytest 回归测试
```

## 设计取舍

这个项目故意没有把所有漏洞类型都做成硬编码流程。固定流程看起来稳定，但在真实站点上容易出现两个问题：一是工具按顺序跑完却没有回答功能点风险，二是遇到作用域、认证或工具失败时继续重复无效步骤。

因此当前版本把程序侧定位为执行层和安全边界，LLM 负责根据证据选择下一步。这样仍然需要兜底逻辑，但兜底只处理异常情况，不再代替 LLM 做主要规划。
