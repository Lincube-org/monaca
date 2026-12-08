| provider | 服务端 | 控制台 | 登录页 | 证据(文件:行) | 结论 |
|---|---|---|---|---|---|
| `generic` | 支持；接受自定义 authorize/token/userinfo 端点和 scopes。 | 类型与下拉都可选。 | 不配置 provider；拉取租户 connector 列表并动态渲染。 | `crates/monaca-server/src/social.rs:2011-2021,260-279`; `apps/console/src/api/types.ts:258-266`; `apps/console/src/pages/ConnectorsPage.vue:430-438`; `apps/auth-ui/src/api/social.ts:71-88`; `apps/auth-ui/src/pages/SignInPage.vue:663,1966-1985` | 无已证实缺口。 |
| `github` | 支持，内置 preset。 | 类型、preset、下拉均有。 | 已配置时动态显示。 | `crates/monaca-server/src/social.rs:88-96`; `apps/console/src/api/types.ts:258-266`; `apps/console/src/pages/ConnectorsPage.vue:70-76,431`; `apps/auth-ui/src/api/social.ts:71-88`; `apps/auth-ui/src/pages/SignInPage.vue:1966-1985` | 无配置/展示缺口。 |
| `google` | 支持，内置 preset。 | 类型、preset、下拉均有。 | 已配置时动态显示。 | `crates/monaca-server/src/social.rs:97-105`; `apps/console/src/api/types.ts:258-266`; `apps/console/src/pages/ConnectorsPage.vue:77-82,432`; `apps/auth-ui/src/api/social.ts:71-88`; `apps/auth-ui/src/pages/SignInPage.vue:1966-1985` | 无配置/展示缺口。 |
| `wechat_qr` | 支持，内置 preset，归 `china_social::owns`。 | 类型、preset、下拉均有。 | 已配置时动态显示。 | `crates/monaca-server/src/social.rs:107-115`; `crates/monaca-server/src/china_social.rs:22-27`; `apps/console/src/api/types.ts:258-266`; `apps/console/src/pages/ConnectorsPage.vue:83-91,433`; `apps/auth-ui/src/api/social.ts:71-88`; `apps/auth-ui/src/pages/SignInPage.vue:1966-1985` | 无配置/展示缺口。 |
| `wechat_mp` | 支持，内置 preset，归 `china_social::owns`。 | 类型、preset、下拉均有。 | 已配置时动态显示。 | `crates/monaca-server/src/social.rs:117-125`; `crates/monaca-server/src/china_social.rs:22-27`; `apps/console/src/api/types.ts:258-266`; `apps/console/src/pages/ConnectorsPage.vue:92-97,434`; `apps/auth-ui/src/api/social.ts:71-88`; `apps/auth-ui/src/pages/SignInPage.vue:1966-1985` | 无配置/展示缺口。 |
| `feishu` | 支持，内置 preset，归 `china_social::owns`。 | 类型、preset、下拉均有。 | 已配置时动态显示。 | `crates/monaca-server/src/social.rs:126-134`; `crates/monaca-server/src/china_social.rs:22-27`; `apps/console/src/api/types.ts:258-266`; `apps/console/src/pages/ConnectorsPage.vue:98-103,435`; `apps/auth-ui/src/api/social.ts:71-88`; `apps/auth-ui/src/pages/SignInPage.vue:1966-1985` | 无配置/展示缺口。 |
| `wecom` | 支持，内置 preset，归 `china_social::owns`。 | 类型、preset、下拉均有。 | 已配置时动态显示。 | `crates/monaca-server/src/social.rs:136-144`; `crates/monaca-server/src/china_social.rs:22-27`; `apps/console/src/api/types.ts:258-266`; `apps/console/src/pages/ConnectorsPage.vue:104-109,436`; `apps/auth-ui/src/api/social.ts:71-88`; `apps/auth-ui/src/pages/SignInPage.vue:1966-1985` | 无配置/展示缺口。 |
| `dingtalk` | 支持，内置 preset，归 `china_social::owns`。 | 类型、preset、下拉均有。 | 已配置时动态显示。 | `crates/monaca-server/src/social.rs:145-153`; `crates/monaca-server/src/china_social.rs:22-27`; `apps/console/src/api/types.ts:258-266`; `apps/console/src/pages/ConnectorsPage.vue:110-116,437`; `apps/auth-ui/src/api/social.ts:71-88`; `apps/auth-ui/src/pages/SignInPage.vue:1966-1985` | 无配置/展示缺口。 |
| auth-ui 静态类型差异：上述五种中国 provider | 服务端支持。 | 控制台类型与选项覆盖。 | 运行时按 connector 列表渲染；`SocialConnector.provider` / `SocialLinkDetails.provider` 的 TS 联合类型仍只有 `generic`、`github`、`google`。 | `apps/auth-ui/src/api/social.ts:11-23,71-88`; `apps/auth-ui/src/pages/SignInPage.vue:663,1977-1985`; `apps/console/src/api/types.ts:258-266`; `apps/console/src/pages/ConnectorsPage.vue:430-438` | 是静态类型遗漏；当前登录页按钮不依赖 provider 值，不构成运行时缺口。 |
| 未列为专用项的 provider（如 Apple、Microsoft Entra ID、Facebook） | 没有对应专用 preset/白名单项；`generic` 可接受自定义端点。 | 没有对应专用类型/选项；有 `generic` 选项。 | 无固定 provider 菜单；会展示已配置的 connector。 | `crates/monaca-server/src/social.rs:87-154,2011-2021,274-279`; `apps/console/src/api/types.ts:258-266`; `apps/console/src/pages/ConnectorsPage.vue:430-438`; `apps/auth-ui/src/api/social.ts:71-88`; `apps/auth-ui/src/pages/SignInPage.vue:1966-1985` | 两端都缺专用集成；范围内文件未给出目标 provider 清单，且 `generic` 可能覆盖协议兼容项，因此不能据此判定这些登录方式整体不可用。 |

---

## What the lead did with this review

| finding | action |
|---|---|
| five China providers unreachable from the console | wired into the console and the sign-in bundle's types |
| auth-ui kept a three-provider union | fixed; names now match the server |
| Apple, Microsoft and friends have no dedicated preset | **Microsoft Entra ID added** (standard OIDC + Graph userinfo). Apple is not a preset and cannot be one: it has no userinfo endpoint, requires `response_mode=form_post` and a JWT client secret signed with an ES256 key, so its identity comes from the id_token only. Recorded as a real gap, not a configuration. |

The `generic` mapping still covers any OIDC provider whose userinfo endpoint speaks the standard
shape, which is why the absence of a preset is a convenience problem for some providers and a
capability problem for exactly one (Apple).
