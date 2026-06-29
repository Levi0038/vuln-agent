# LLM 主导的功能点研究流设计

## 背景

当前 Agent 已经具备爬取、抓包导入、业务逻辑重放、低风险 payload probe 和报告能力，但运行表现仍偏模板化。典型问题是：Agent 能从站点中看到“用户中心、分类列表、购物车、登录”等功能点，却很快转向通用漏洞模板扫描，甚至把无依据参数拼到首页做测试。这会导致测试动作脱离真实业务功能，产出低价值 finding。

本设计目标是让 LLM 继续作为主导者，但给它更好的功能点上下文和实验约束，使每一次测试都从真实站点功能出发。

## 目标

- 让 Agent 先理解站点功能，再决定漏洞假设和实验。
- 保持 LLM 主导，不新增大量硬编码业务测试器。
- 每次工具调用都必须绑定功能点、证据依据和明确实验目的。
- 避免无依据模板化测试，例如随意把 `is_admin` 拼到首页。
- 报告按“功能点 -> 假设 -> 实验 -> 证据 -> 结论”呈现。

## 非目标

- 不实现破坏性测试、批量爆破或高风险 payload。
- 不为每一种业务场景创建独立硬编码工具。
- 不替代现有 `business_logic`、`llm_payload_probe`、`advanced_vuln_scan` 等通用工具。
- 不要求第一阶段完整理解所有行业业务，只建立可迭代的功能点建模框架。

## 核心设计

### 1. 功能点地图

新增功能点摘要层，从已有证据中生成 LLM 可读的 feature map。数据来源包括：

- `site_crawl` 和 `playwright_crawl` 发现的页面、表单、脚本、链接。
- JavaScript API 提取结果。
- `traffic_import` 导入的登录后请求、headers、body。
- endpoint URL、method、参数名、路径关键词。
- 页面标题、表单 action、按钮文本等可用语义。

功能点条目建议结构：

```json
{
  "feature_id": "feature-user-center-1",
  "name": "用户中心",
  "category": "account",
  "confidence": 0.86,
  "evidence": [
    "发现 endpoint: /UserService.aspx",
    "导入登录后抓包包含 Cookie",
    "URL 命中 user/service 关键词"
  ],
  "endpoints": [
    {
      "method": "GET",
      "url": "https://example.com/UserService.aspx",
      "source": "site_crawl"
    }
  ],
  "parameters": [],
  "auth_required_guess": true,
  "state_changing_guess": false
}
```

第一阶段分类保持轻量：

- `auth`：登录、注册、找回密码、退出。
- `account`：用户中心、个人资料、会员中心。
- `commerce`：购物车、订单、支付、商品详情。
- `search`：搜索、筛选、分类列表。
- `file_transfer`：上传、下载、附件、图片、文档。
- `form`：留言、反馈、咨询、表单提交。
- `admin`：后台、管理、权限入口。
- `api`：接口服务、JSON、GraphQL、Swagger。
- `content`：新闻、详情页、富文本内容。
- `unknown`：证据不足但可能有价值的功能。

### 2. LLM 生成业务假设

`research_context` 应加入 `feature_map` 和 `feature_hypotheses`。LLM 根据功能点生成假设，而不是先从漏洞类型生成模板。

示例：

```json
{
  "feature_id": "feature-user-center-1",
  "feature": "用户中心",
  "hypothesis": "用户中心可能存在未授权访问",
  "evidence_basis": [
    "存在 /UserService.aspx",
    "用户提供了登录后抓包",
    "该功能疑似需要登录态"
  ],
  "experiment": "认证态与去认证态请求对比",
  "recommended_tool": "business_logic",
  "expected_observation": "状态码、正文长度、个人信息字段或跳转位置存在明显差异",
  "risk_level": "low"
}
```

不同功能点的启发式只用于提示 LLM，不直接强制工具：

- 用户中心：认证态/去认证态、用户 ID 参数、个人信息字段。
- 购物车/订单：商品 ID、数量、订单 ID、价格字段是否可被低风险对比。
- 搜索/筛选：反射、参数影响、错误回显。
- 文件下载：文件 ID/path、是否需要认证、是否泄露非当前用户资源。
- 上传：后缀、Content-Type、上传路径回显和访问权限。
- 表单：CSRF token、重复提交、字段反射。
- API/GraphQL：未授权、schema 暴露、敏感接口。

### 3. 实验协议

LLM 调用 `run_tool` 前必须给出实验协议。协议不限制 LLM 的思考方向，但要求它说明测试依据。

建议字段：

```json
{
  "feature_id": "feature-user-center-1",
  "feature_name": "用户中心",
  "hypothesis": "可能存在未授权访问",
  "evidence_basis": ["endpoint /UserService.aspx", "已导入登录后抓包"],
  "experiment": "认证态/去认证态对比",
  "tool_name": "business_logic",
  "tool_input": {
    "url": "https://example.com/",
    "endpoints": []
  },
  "expected_observation": "未认证响应不应包含用户信息",
  "stop_condition": "如果未认证为 401/302 且无敏感字段，则降低该假设优先级"
}
```

Planner 和 fallback 应执行轻量约束：

- 如果 `run_tool` 是漏洞验证类工具，必须能追溯到 feature 或 finding。
- 如果缺少 `feature_id` 但工具输入使用了新参数，应要求 LLM 先说明证据，或改为 `reflect`。
- 禁止把凭空参数拼到首页。参数必须来自 crawl、traffic、表单、JS、OpenAPI 或上一轮 finding。
- `advanced_vuln_scan` 不能作为“模板泛扫默认动作”；它应服务于某个功能点或 API 集合。

### 4. 通用工具保持少量

不新增大量业务专用工具。第一阶段复用现有工具：

- `site_crawl` / `playwright_crawl`：发现页面、表单、脚本和动态路由。
- `business_logic`：认证态/去认证态、单账号或多账号差异。
- `llm_payload_probe`：由 LLM 基于功能点生成低风险 probes。
- `advanced_vuln_scan`：用于有功能依据的 API/GraphQL/上传/重定向等低风险检测。
- `reflect`：当证据不足或最近工具无增量时，让 LLM 重排功能假设。

后续如果确实需要，可以新增一个很薄的 `feature_probe`，但第一阶段不建议引入。先让 LLM 通过实验协议驱动现有工具。

## 数据流

1. 用户输入目标和授权。
2. Agent 初始化 run。
3. 导入抓包或执行爬取。
4. `build_llm_safe_context` 增加功能点地图。
5. `build_research_context` 根据功能点生成业务假设。
6. Planner 要求 LLM 选择某个功能假设并输出实验协议。
7. Runner 校验协议基本完整性，再调用通用工具。
8. 工具结果写入 observations/findings。
9. Reflection 根据实验结果更新功能点状态和假设优先级。
10. 报告按功能点组织结论。

## 错误处理和降级

- 如果功能点地图为空，优先继续爬取或导入流量，而不是直接漏洞模板扫描。
- 如果 LLM 输出 JSON 异常，fallback 先看最高优先级功能假设，选择对应通用工具或 `reflect`。
- 如果工具最近重复无增量，应降低该功能假设优先级，并换功能点。
- 如果功能点需要认证但没有抓包/Cookie，Agent 应明确请求认证上下文。
- 如果候选功能点来自站外资产或 candidate 资产，只允许被动分析或报告，不主动测试。

## 报告变化

报告新增“功能点研究”部分：

```text
功能点：用户中心
证据：/UserService.aspx；已导入登录后抓包
假设：可能存在未授权访问
实验：认证态/去认证态对比
结果：未认证 302，认证态 200，未发现未授权访问
下一步：如需验证水平越权，提供第二个测试账号
```

Finding 仍保留原格式，但必须尽量关联 `feature_id` 和实验协议。

## 测试计划

- 单元测试：URL、表单、JS API 和抓包请求能生成合理 feature map。
- 单元测试：`research_context` 能基于功能点生成业务假设，且优先级高于通用漏洞模板。
- 单元测试：planner fallback 在 LLM JSON 异常时使用功能假设，而不是直接报告。
- 单元测试：`llm_payload_probe` 输入参数必须来自证据源，禁止凭空参数拼首页。
- 集成测试：给定包含登录后抓包和用户中心 endpoint 的 run，Agent 应优先选择认证态/去认证态对比。
- 报告测试：输出功能点、假设、实验和证据链。

## 验收标准

- 对包含用户中心、购物车、搜索等功能的站点，Agent 进度中能显示当前功能点和对应假设。
- 工具调用理由不再只说“可能存在 XSS/SQLi/SSRF”，而是说明具体功能点依据。
- 不再出现无来源参数拼到首页的测试动作。
- 当发现多个功能点时，Agent 能在无增量后切换功能点，而不是重复同类模板扫描。
- 报告能解释每个结论来自哪个功能点和哪个实验。
