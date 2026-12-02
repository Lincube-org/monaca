# Monaca 文档

按「先跑起来，再理解，再查证」的顺序组织。

## 一、上手

| 文档 | 内容 |
|---|---|
| [walkthrough-dcr.md](./walkthrough-dcr.md) | **从零开始，不找管理员**：自助注册客户端 → 用户登录 → 校验 ID token → 吊销。R1-01 全流程，每步有可执行命令与成功判据 |
| [Node quickstart](./quickstart-node.md) | 十分钟从零到拿到并校验 ID token；含 typed SDK、API key 与 `@monaca/node` 适配器 |
| [Vue quickstart](./quickstart-vue.md) | 浏览器端 PKCE 登录、路由守卫、`@monaca/vue` 组合式函数，以及为什么 token 不进 localStorage |

三篇都可独立复现：照着做不需要读其他文档。走 walkthrough 的每一步都由
`scripts/e2e/docs-walkthrough.ts` 在 CI 里对着真实服务器断言一遍 —— 文档写错或端点变了，脚本先红，
不会等到读者踩坑。

## 二、理解

| 文档 | 内容 |
|---|---|
| [architecture.md](./architecture.md) | Rust 协议引擎 + Bun 网关的分工、多租户隔离、请求路径 |
| [threat-model.md](./threat-model.md) | STRIDE 面与每个 P0/P1 风险对应的控制项 |
| [adr/](./adr/) | 架构决策记录；推翻既往决策必须先写新 ADR |

关键决策：

- [ADR-0001](./adr/0001-rust-bun-security-boundary.md) — Rust/Bun 的安全边界
- [ADR-0002](./adr/0002-multi-tenancy-isolation-and-noinherit.md) — 多租户隔离与 NOINHERIT
- [ADR-0003](./adr/0003-deliberate-exclusions-and-adr-gate.md) — 刻意排除项与 ADR 门禁
- [ADR-0004](./adr/0004-database-backed-revocation-and-key-rotation.md) — 库支撑的吊销与密钥轮换
- [ADR-0005](./adr/0005-phone-number-as-a-sign-in-identifier.md) — 手机号作为登录标识符

## 三、查证

| 文档 | 内容 |
|---|---|
| [contracts/m0.md](./contracts/m0.md) | **绑定契约**：端点、请求/响应形状、错误码、DDL。实现与它不一致时以它为准 |
| [requirements.md](./requirements.md) | R1–R13 差距清单，含已实现/未实现状态 |
| [roadmap.md](./roadmap.md) | 批次 A–P 的完成项、验证方式与已知限制 |
| `spec/openapi.json` | 由代码生成的 OpenAPI 文档；SDK 与漂移检查都基于它 |

审计导出（§8.6、R10-01）的验证不需要本仓库的任何代码：`bun run audit:verify <export.ndjson>`
是一个独立的参考实现，只依赖 Node 标准库，证明"接收方无需信任服务端即可校验"这件事本身成立。

## 四、本仓库的验收文化

每个能力收尾时必须同时具备：

1. **契约更新** — `docs/contracts/m0.md` 与 OpenAPI 同步
2. **迁移** — 涉及存储时新增 `tenant_NN.sql`，版本号严格递增
3. **正向 e2e** — 能力确实可用
4. **负向 e2e** — 越权、重放、过期、错误输入被正确拒绝

只有配置开关、没有 e2e 的改动不算完成。推翻 ADR-0003 中任何刻意排除项，必须先写新 ADR。

## 五、文档与代码的一致性

`docs/` 里的每条"不存在"或"已实现"都应能在代码里核实。发现漂移时，修正文档与修正代码同等重要 —— 一份说错了的文档比没有文档更糟。
