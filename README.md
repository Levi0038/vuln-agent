# Vuln Agent 中文说明

`vuln-agent` 是一个面向授权安全测试的命令行漏洞挖掘 agent。

第一版的核心入口是对话式命令：用户只需要用自然语言告诉 agent 目标资产和授权情况，agent 会用 LLM 理解任务，再通过多步 action loop 自主决定下一步工具调用。每一步都会把当前 run 记忆、工具结果、失败信息和 finding 摘要反馈给 LLM，由 LLM 继续规划，Python 执行器只负责安全约束、工具调用、落库和报告生成。

## 快速开始

1. 安装依赖：

```bash
pip install -e ".[dev]"
```

2. 配置 `.env`：

```env
LLM_PROVIDER=openai
LLM_MODEL=gpt-5.5
LLM_API_KEY=your_api_key
LLM_BASE_URL=https://api.openai.com/v1
```

3. 检查 LLM：

```bash
python -m vuln_agent llm-test
```

4. 启动对话式 agent：

```bash
python vuln-agent.py
```

也可以直接输入一句自然语言任务：

```bash
python vuln-agent.py "我确认对 https://example.com 有授权，请做一次完整扫描，允许外部工具和 nuclei，并生成报告"
```

上面的启动脚本是最终用户推荐入口。下面这种模块方式也可以使用：

```bash
python -m vuln_agent agent
```

或者直接传入一句话：

```bash
python -m vuln_agent agent "我确认对 https://example.com 有授权，请做一次完整扫描，允许外部工具和 nuclei，并生成报告"
```

如果用户没有明确授权，agent 会先追问，不会启动扫描。

## 用户交互方式

直接运行：

```bash
python vuln-agent.py
```

然后在提示符里输入自然语言：

推荐说法：

```text
我确认有授权，测试 https://example.com，跑标准扫描并生成报告。
```

```text
这个 IP 是我的资产：120.26.50.9。请做完整扫描，外部工具和 nuclei 都可以用。
```

```text
我有授权。目标是 https://api.example.com，同时导入 ./openapi.yaml，重点看接口和越权问题。
```

agent 会输出：

- 本次 run id
- 扫描目标
- 工作流状态
- finding 数量
- 工具失败数量
- run 目录
- `report.md`
- `report.json`

运行产物默认写入：

```text
runs/<run_id>/
  artifacts/
  metadata.json
  config.snapshot.json
  run.db
  report.md
  report.json
```

## 当前能力

第一版已经包含以下能力：

- LLM 驱动的自然语言任务理解。
- LLM 多步推理 action loop：`init_run`、`import_openapi`、`run_workflow`、`generate_report`、`compare_history`、`finish` 等动作由 LLM 根据记忆状态选择。
- LLM 证据闭环：每轮会把工具结果、攻击面、finding、误报反馈压缩成安全上下文，供 LLM 判断下一步。
- LLM 细粒度工具调用：除大工作流外，LLM 可以直接选择 `run_tool` 调用单个工具，例如 `advanced_vuln_scan`。
- LLM 反思机制：支持 `reflect` 动作，形成“假设 -> 验证 -> 反思 -> 调整”的策略记忆。
- Finding 假设生成：报告中会为 finding 附带可验证假设和复核步骤；LLM reflection 返回的 `finding_hypotheses` 会优先使用。
- 误报反馈记忆：`false_positive` 反馈会进入后续 LLM 安全上下文，用于降低类似证据的优先级。
- 授权确认门控。
- 目标 URL / 域名 / IP 归一化。
- SQLite 记忆库。
- LangGraph 多步骤工作流。
- 工具注册、调用、错误隔离和结构化落库。
- 基础信息收集：HTTP、DNS、robots、sitemap、TLS。
- 外部工具适配：ProjectDiscovery httpx、katana、nuclei、nmap。
- 页面爬取、JS API 提取、Swagger/OpenAPI 探测。
- OpenAPI/Swagger 文档导入。
- Burp XML、HAR、原始 HTTP 请求导入，并保存为可重放请求模板。
- 攻击面建模。
- 低风险漏洞检测：暴露文件、Swagger 暴露、目录遍历索引、debug 页面、CORS、open redirect、JS 敏感信息等。
- 高级低风险漏洞检测：SSRF sink、文件上传面、SQLi 报错、XSS 反射、GraphQL introspection、JWT 安全信号、深度 CORS、Host Header、缓存投毒、重定向链、敏感 OpenAPI/API 路由。
- nuclei 自动指纹选模板。
- 登录态业务检测：Cookie/Header、登录脚本、双账号差异比较、请求重放、token 自动替换、IDOR、水平/垂直越权、未授权 API、Mass Assignment、敏感信息泄露。
- 插件化工具系统：通过 Python 插件扩展工具注册表，并继续走统一的安全门控、调用和落库链路。
- finding 去重、验证和人工反馈。
- 历史扫描对比。
- Markdown / JSON 报告。

## 安全边界

本项目只用于授权测试。

默认安全策略：

- 没有授权表达时，对话式 agent 不会启动扫描。
- 主动检测需要明确授权。
- 默认不执行破坏性 HTTP 方法。
- 外部工具缺失时记录为结构化失败，不中断主流程。
- 所有工具结果、错误、finding 和 artifact 都落库，便于审计和复盘。

## 认证配置

业务漏洞检测可以在 `config.yaml` 中配置两个普通账号：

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

也可以通过登录脚本动态生成 Cookie/Header。脚本输出 JSON：

```yaml
auth:
  profiles:
    user_a:
      login_script: scripts/login_user_a.py
    user_b:
      login_script: scripts/login_user_b.py
```

脚本输出示例：

```json
{
  "headers": {
    "Cookie": "session=..."
  }
}
```

## Burp / HAR 请求导入

当你已经有 Burp 抓包、HAR 文件或单个原始 HTTP 请求时，可以导入到当前 run：

```bash
python -m vuln_agent traffic-import <run_id> ./burp.xml
python -m vuln_agent traffic-import <run_id> ./traffic.har
python -m vuln_agent traffic-import <run_id> ./request.http
```

导入后会落库：

- endpoint：方法、URL、来源。
- parameter：query/body 参数及类型推断。
- observation：完整请求模板，包括 headers 和 body。

后续 `business-scan` / LangGraph 工作流会优先使用这些请求模板重放。业务检测会从前序响应中提取 `csrf`、`xsrf`、`token`、`nonce`、`authenticity_token` 等值，并在后续请求的 query、body、JSON 和 header 中自动替换旧 token。

## 高级命令

下面这些命令主要是 agent 内部工具层，也可用于调试：

```bash
python vuln-agent.py tools
python vuln-agent.py llm-test
python -m vuln_agent scan https://example.com --authorized
python -m vuln_agent agent-run <run_id> --approved --external-tools --nuclei
python -m vuln_agent recon <run_id>
python -m vuln_agent crawl <run_id>
python -m vuln_agent surface <run_id>
python -m vuln_agent safe-scan <run_id> --approved
python -m vuln_agent tool-run <run_id> advanced_vuln_scan "{\"url\":\"https://example.com\"}" --approved
python -m vuln_agent nuclei-scan <run_id> --approved
python -m vuln_agent business-scan <run_id> --approved
python -m vuln_agent openapi-import <run_id> ./openapi.yaml
python -m vuln_agent traffic-import <run_id> ./burp.xml
python -m vuln_agent report <run_id>
python -m vuln_agent compare <run_id> --baseline-run-id <old_run_id>
python -m vuln_agent finding-feedback <run_id> <finding_id> false_positive --note "人工复核误报"
python -m vuln_agent tools
```

## 外部工具

可选外部工具：

- `httpx`
- `katana`
- `nmap`
- `nuclei`

没有安装时，agent 会记录失败和限制，并继续生成报告。

## 插件化工具

插件是普通 Python 文件，可以暴露 `register_tools(registry)` 或 `get_tools()`。项目会自动加载内置 `plugins/` 目录，也可以通过 `VULN_AGENT_PLUGIN_PATH` 增加自己的插件目录：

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
        return ToolResult.ok(output={"observations": [{"type": "demo", "value": {"ok": True}, "confidence": 1.0}]})


def register_tools(registry):
    registry.register(DemoTool())
```

设置插件目录：

```bash
set VULN_AGENT_PLUGIN_PATH=plugins
python vuln-agent.py tools
```

插件工具会和内置工具一样经过风险策略、授权检查、错误隔离和结构化落库。插件加载失败不会中断内置工具，`tools` 命令会显示插件加载错误。

项目内置了 `plugins/ctf_tools_plugin.py`，用于集成 `D:\ctf\tools` 中适合自动化的工具：

- `ctf_tools_inventory`：只读盘点本地重要工具。
- `ctf_nuclei`：调用 `D:\ctf\tools\pentest testing\nuclei.exe`，使用低速率 JSONL 输出并复用统一 finding 解析。
- `ctf_httpx`：调用 `D:\ctf\tools\web\projectdiscovery\httpx\pd-httpx.exe` 或 `httpx.exe`，进行 HTTP 指纹探测。
- `ctf_katana`：调用 `D:\ctf\tools\web\projectdiscovery\katana\katana.exe`，进行 scoped crawling。
- `ctf_dirsearch`：调用 `D:\ctf\tools\web\dirsearch-master\dirsearch.py`，使用保守线程和 JSON 报告解析目录/敏感路径。
- `ctf_fscan`：调用 `D:\ctf\tools\pentest testing\fscan`，用于受控主机/服务识别；若本机二进制不可执行，会结构化记录失败。

`BurpSuite`、`AWVS`、`AntSword`、`ShiroAttack`、`ysoserial`、`CS`、`Supershell`、代理隧道、提权、逆向、取证等工具不会默认自动运行；它们只进入 inventory 或需要人工确认具体场景后再扩展插件。

## 测试

```bash
python -m pytest -q
```

新增靶场回归测试覆盖：

- Burp/HAR/原始请求导入。
- 请求模板重放与 token 自动替换。
- IDOR 与 Mass Assignment 检测。
- 插件工具注册、列出、调用和落库。
- LLM `run_tool` / `reflect` 推理闭环。
- 高级低风险漏洞检测模块。
