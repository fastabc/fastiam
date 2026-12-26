# FastIAM 第三方 OAuth 2.0 / OIDC 提供方配置说明与参数 KEY 参考

FastIAM 在 `authkit/oauth2` 中内置了 **52 个主流第三方 OAuth 2.0 / OIDC 预设**（覆盖 [`github.com/golang/oauth2`](https://github.com/golang/oauth2) 全部在役交互式登录提供方并保留内置微信扫码登录），另支持通用 `oidc` 与 `custom` 自定义提供方。根模块依然保持**零第三方依赖**（仅 Go 标准库与 `fastkit`），全部外呼均受 `fastkit/netx/ssrf` 防护。

> **管理页面**：同级仓 `fastui/plugins/plugin-iam` 的 **外部身份源 (IdP)** 页面内置了同步的提供方目录（按使用广泛程度排序）、接入配置步骤、可一键复制的回调地址、参数 KEY / 环境变量 KEY 清单及配置抽屉。后端可通过 `IdPService.OAuthProviderCatalog()` 或 `authkit/oauth2/catalog`（`catalog.AllProviderDescriptors()` / `catalog.PresetCatalog()`）向宿主 BFF 暴露同一份元数据。

---

## 一、支持的第三方 OAuth 提供方清单（按使用广泛程度排序）

`oauth2.BuiltinPresets()`、`catalog.PresetCatalog()` 与 `IdPService.ListEnabledOAuth()` 均严格按下列普及度顺序排列（`Order = 10, 20, ..., 520`）：

| 排序 | Kind (`kind`) | 提供方 | `golang/oauth2` 参考 | 协议 | 默认 PKCE | Token 鉴权 | 必填参数 KEY | 默认 Scopes | 开发者控制台 |
|---:|---|---|---|---|---|---|---|---|---|
| 1 | `google` | Google | `endpoints.Google` | OIDC | S256 | `post` | `client_id`, `client_secret` | `openid email profile` | https://console.cloud.google.com/apis/credentials |
| 2 | `github` | GitHub | `endpoints.GitHub` | OAuth2 | S256 | `post` | `client_id`, `client_secret` | `read:user user:email` | https://github.com/settings/developers |
| 3 | `microsoft` | Microsoft (Entra ID) | `endpoints.AzureAD` | OIDC | S256 | `post` | `client_id`, `client_secret`（可选 `tenant`，默认 `common`） | `openid profile email User.Read` | https://entra.microsoft.com/ |
| 4 | `apple` | Apple | `endpoints.Apple` | OIDC | Off | `post` | `client_id`, `client_secret` (ES256 JWT) | `name email` | https://developer.apple.com/account/resources/identifiers/list/serviceId |
| 5 | `facebook` | Facebook | `endpoints.Facebook` | OAuth2 | Off | `post` | `client_id`, `client_secret` | `email,public_profile` | https://developers.facebook.com/apps/ |
| 6 | `wechat` | WeChat (微信) | *(FastIAM 内置)* | OAuth2 | Off | `query` | `client_id` (AppID), `client_secret` (AppSecret) | `snsapi_login` | https://open.weixin.qq.com/ |
| 7 | `x` | X (Twitter) | `endpoints.X` | OAuth2 | S256 | `basic` | `client_id`（机密客户端加 `client_secret`） | `users.read tweet.read` | https://developer.x.com/en/portal/dashboard |
| 8 | `linkedin` | LinkedIn | `endpoints.LinkedIn` | OIDC | Off | `post` | `client_id`, `client_secret` | `openid profile email` | https://www.linkedin.com/developers/apps |
| 9 | `discord` | Discord | `endpoints.Discord` | OAuth2 | S256 | `post` | `client_id`, `client_secret` | `identify email` | https://discord.com/developers/applications |
| 10 | `gitlab` | GitLab | `endpoints.GitLab` | OIDC | S256 | `post` | `client_id`, `client_secret`（私有部署可选 `domain`） | `openid profile email` | https://gitlab.com/-/user_settings/applications |
| 11 | `slack` | Slack | `endpoints.Slack` | OIDC | S256 | `post` | `client_id`, `client_secret` | `openid profile email` | https://api.slack.com/apps |
| 12 | `amazon` | Amazon | `endpoints.Amazon` | OAuth2 | S256 | `post` | `client_id`, `client_secret` | `profile` | https://developer.amazon.com/loginwithamazon/console/site/lwa/overview.html |
| 13 | `aws_cognito` | AWS Cognito | `endpoints.AWSCognito` | OIDC | S256 | `post` | `client_id`, `domain`（可选 `client_secret`） | `openid email profile` | https://console.aws.amazon.com/cognito/ |
| 14 | `azure_ad_b2c` | Azure AD B2C | `endpoints.AzureADB2CEndpoint` | OIDC | S256 | `post` | `client_id`, `client_secret`, `tenant`, `policy` | `openid profile email` | https://portal.azure.com/ |
| 15 | `qq` | QQ | `endpoints.QQ` | OAuth2 | Off | `query` | `client_id` (APP ID), `client_secret` (APP Key) | `get_user_info` | https://connect.qq.com/ |
| 16 | `line` | LINE | `endpoints.Line` | OIDC | S256 | `post` | `client_id`, `client_secret` | `profile openid email` | https://developers.line.biz/console/ |
| 17 | `kakao` | Kakao | `endpoints.KaKao` | OAuth2 | S256 | `post` | `client_id`（可选 `client_secret`） | `profile_nickname profile_image account_email` | https://developers.kakao.com/console/app |
| 18 | `naver` | Naver | `endpoints.Naver` | OAuth2 | Off | `post` | `client_id`, `client_secret` | *(控制台配置)* | https://developers.naver.com/apps/#/register |
| 19 | `paypal` | PayPal | `endpoints.PayPal` | OIDC | Off | `basic` | `client_id`, `client_secret` | `openid profile email` | https://developer.paypal.com/dashboard/applications/live |
| 20 | `yahoo` | Yahoo | `endpoints.Yahoo` | OIDC | S256 | `basic` | `client_id`, `client_secret` | `openid profile email` | https://developer.yahoo.com/apps/ |
| 21 | `spotify` | Spotify | `endpoints.Spotify` | OAuth2 | S256 | `basic` | `client_id`, `client_secret` | `user-read-email user-read-private` | https://developer.spotify.com/dashboard |
| 22 | `twitch` | Twitch | `endpoints.Twitch` | OIDC | S256 | `post` | `client_id`, `client_secret` | `openid user:read:email` | https://dev.twitch.tv/console/apps |
| 23 | `bitbucket` | Bitbucket | `endpoints.Bitbucket` | OAuth2 | S256 | `basic` | `client_id`, `client_secret` | `account email` | https://bitbucket.org/account/settings/oauth-consumers/ |
| 24 | `zoom` | Zoom | `endpoints.Zoom` | OAuth2 | S256 | `basic` | `client_id`, `client_secret` | `user:read:user` | https://marketplace.zoom.us/develop/create |
| 25 | `dropbox` | Dropbox | `endpoints.Dropbox` | OAuth2 | S256 | `post` | `client_id`, `client_secret` | `account_info.read` | https://www.dropbox.com/developers/apps |
| 26 | `instagram` | Instagram | `endpoints.Instagram` | OAuth2 | Off | `post` | `client_id`, `client_secret` | `instagram_business_basic` | https://developers.facebook.com/apps/ |
| 27 | `pinterest` | Pinterest | `endpoints.Pinterest` | OAuth2 | Off | `basic` | `client_id`, `client_secret` | `user_accounts:read` | https://developers.pinterest.com/apps/ |
| 28 | `shopify` | Shopify | `endpoints.Shopify` | OAuth2 | Off | `post` | `client_id`, `client_secret`, `host` | `read_orders` | https://partners.shopify.com/ |
| 29 | `ebay` | eBay | `ebay.Endpoint` | OAuth2 | Off | `basic` | `client_id`, `client_secret` | `https://api.ebay.com/oauth/api_scope/commerce.identity.readonly` | https://developer.ebay.com/my/keys |
| 30 | `vk` | VK (VKontakte) | `endpoints.Vk` | OAuth2 | Off | `post` | `client_id`, `client_secret` | `email` | https://dev.vk.com/admin/apps-list |
| 31 | `yandex` | Yandex | `endpoints.Yandex` | OAuth2 | S256 | `post` | `client_id`, `client_secret` | `login:email login:info login:avatar` | https://oauth.yandex.com/ |
| 32 | `battlenet` | Battle.net | `endpoints.Battlenet` | OIDC | Off | `basic` | `client_id`, `client_secret` | `openid` | https://develop.battle.net/access/clients |
| 33 | `stackoverflow` | Stack Overflow | `endpoints.StackOverflow` | OAuth2 | Off | `post` | `client_id`, `client_secret`, `api_key` | *(可选)* | https://stackapps.com/apps/oauth/register |
| 34 | `asana` | Asana | `endpoints.Asana` | OIDC | S256 | `post` | `client_id`, `client_secret` | `openid profile email` | https://app.asana.com/0/my-apps |
| 35 | `patreon` | Patreon | `endpoints.Patreon` | OAuth2 | Off | `post` | `client_id`, `client_secret` | `identity identity[email]` | https://www.patreon.com/portal/registration/register-clients |
| 36 | `uber` | Uber | `endpoints.Uber` | OAuth2 | Off | `post` | `client_id`, `client_secret` | `profile` | https://developer.uber.com/dashboard/ |
| 37 | `coinbase` | Coinbase | `endpoints.Coinbase` | OAuth2 | S256 | `post` | `client_id`, `client_secret` | `wallet:user:read wallet:user:email` | https://portal.cdp.coinbase.com/ |
| 38 | `strava` | Strava | `endpoints.Strava` | OAuth2 | Off | `post` | `client_id`, `client_secret` | `read` | https://www.strava.com/settings/api |
| 39 | `fitbit` | Fitbit | `endpoints.Fitbit` | OAuth2 | S256 | `basic` | `client_id`, `client_secret` | `profile` | https://dev.fitbit.com/apps |
| 40 | `mailchimp` | Mailchimp | `endpoints.Mailchimp` | OAuth2 | Off | `post` | `client_id`, `client_secret` | *(无需指定)* | https://admin.mailchimp.com/account/oauth2/ |
| 41 | `heroku` | Heroku | `endpoints.Heroku` | OAuth2 | Off | `post` | `client_id`, `client_secret` | `identity` | https://dashboard.heroku.com/account/applications |
| 42 | `pipedrive` | Pipedrive | `endpoints.Pipedrive` | OAuth2 | Off | `basic` | `client_id`, `client_secret` | `users:read` | https://developers.pipedrive.com/ |
| 43 | `mailru` | Mail.ru | `endpoints.Mailru` | OAuth2 | Off | `basic` | `client_id`, `client_secret` | `userinfo` | https://o2.mail.ru/app/ |
| 44 | `odnoklassniki` | Odnoklassniki (OK.ru) | `endpoints.Odnoklassniki` | OAuth2 | Off | `post` | `client_id`, `client_secret`, `api_key` | `VALUABLE_ACCESS GET_EMAIL` | https://ok.ru/devaccess |
| 45 | `rakuten` | Rakuten | `endpoints.Rakuten` | OIDC | Off | `basic` | `client_id`, `client_secret` | `openid profile email` | https://webservice.rakuten.co.jp/ |
| 46 | `foursquare` | Foursquare | `endpoints.Foursquare` | OAuth2 | Off | `post` | `client_id`, `client_secret` | *(无需指定)* | https://foursquare.com/developers/apps |
| 47 | `openstreetmap` | OpenStreetMap | `endpoints.OpenStreetMap` | OAuth2 | S256 | `post` | `client_id`, `client_secret` | `read_prefs` | https://www.openstreetmap.org/oauth2/applications |
| 48 | `asgardeo` | Asgardeo (WSO2) | `endpoints.AsgardeoEndpoint` | OIDC | S256 | `post` | `client_id`, `client_secret`, `tenant` | `openid profile email` | https://console.asgardeo.io/ |
| 49 | `withings` | Withings | `endpoints.Withings` | OAuth2 | Off | `post` | `client_id`, `client_secret` | `user.info` | https://developer.withings.com/dashboard/ |
| 50 | `splitwise` | Splitwise | `endpoints.Splitwise` | OAuth2 | Off | `post` | `client_id`, `client_secret` | *(无需指定)* | https://secure.splitwise.com/apps |
| 51 | `cern` | CERN | `endpoints.Cern` | OIDC | S256 | `post` | `client_id`, `client_secret` | `openid profile email` | https://application-portal.web.cern.ch/ |
| 52 | `badgr` | Badgr (Canvas Badges) | `endpoints.Badgr` | OAuth2 | Off | `post` | `client_id`, `client_secret` | `r:profile` | https://badgr.com/ |

通用扩展类型（位于内置列表之后）：
- `oidc`（Order 900）：任意标准 OpenID Connect IdP（Okta、Auth0、Keycloak、Authentik、Dex、ZITADEL 等）。
- `custom`（Order 910）：任意自定义 RFC 6749 OAuth 2.0 提供方。

### 未单独列为预设的 `golang/oauth2` 历史条目说明

- `HipChat` / `HipChatServer`：Atlassian 已于 2019–2020 年永久停服。
- `NokiaHealth`：`golang/oauth2` 已标记 Deprecated，由 `withings` 接替。
- `MediaMath` / `MediaMathSandbox`：已破产的广告 DSP 平台，非用户登录身份源。
- `Microsoft`（旧版 `login.live.com`）：已由现代 `microsoft`（`endpoints.AzureAD`，默认 `tenant=common` 同时覆盖企业与个人微软账号）替代。
- `PayPalSandbox`：归入 `paypal`，按需在高级参数中覆盖为 `sandbox.paypal.com` 与 `api.sandbox.paypal.com`。
- `jira` 子包：为服务端 2-legged JWT 签名认证，不适用于交互式浏览器 OAuth 2.0 授权码登录。

---

## 二、配置参数 KEY 与环境变量规范

所有敏感配置均经由 `fastkit/cryptox.SecretBox`（绑定 `idp_config:<realm_id>:<idp_id>` AAD）加密存入 `IdentityProvider.ConfigCipher`，不会写入日志或公开配置 `PublicConfig`。

| 配置 KEY (`config.*`) | 推荐环境变量命名 | 类型 | 敏感 | 适用范围 | 说明 |
|---|---|---|---|---|---|
| `client_id` | `FASTIAM_OAUTH_<KIND>_CLIENT_ID` | `string` | 否 | 全部 | 第三方平台分配的 Client ID / App ID / Services ID |
| `client_secret` | `FASTIAM_OAUTH_<KIND>_CLIENT_SECRET` | `secret` | **是** | 绝大多数 | 第三方平台分配的 Client Secret（Apple 为 ES256 JWT；纯 PKCE 公开客户端可空） |
| `tenant` | `FASTIAM_OAUTH_<KIND>_TENANT` | `string` | 否 | `microsoft`, `azure_ad_b2c`, `asgardeo` | 租户/组织标识（Microsoft 默认 `common`；Azure AD B2C 与 Asgardeo 必填） |
| `domain` | `FASTIAM_OAUTH_<KIND>_DOMAIN` | `url` | 否 | `aws_cognito`, `gitlab` | Cognito 完整 HTTPS 托管域名（必填），或私有部署 GitLab 基础 URL（可选） |
| `policy` | `FASTIAM_OAUTH_<KIND>_POLICY` | `string` | 否 | `azure_ad_b2c` | Azure AD B2C User Flow / 策略名（如 `B2C_1_SignUpSignIn`） |
| `host` | `FASTIAM_OAUTH_<KIND>_HOST` | `string` | 否 | `shopify` | Shopify 店铺主机名，不含协议头（如 `my-store.myshopify.com`） |
| `api_key` | `FASTIAM_OAUTH_<KIND>_API_KEY` | `string` | 加密存储 | `stackoverflow`, `odnoklassniki` | Stack Apps `key` 或 OK.ru 公钥 `application_key` |
| `redirect_url` | `FASTIAM_OAUTH_<KIND>_REDIRECT_URL` | `url` | 否 | 全部（可选） | 显式回调地址；留空时由宿主基础 URL 自动生成 |
| `scopes` | `FASTIAM_OAUTH_<KIND>_SCOPES` | `string[]` | 否 | 全部（可选） | 自定义 Scope 列表；留空沿用预设默认值 |
| `allowed_domains` | `FASTIAM_OAUTH_<KIND>_ALLOWED_DOMAINS` | `string[]` | 否 | 全部（可选） | 邮箱域名白名单（仅对已验证邮箱生效） |
| `pkce` | `FASTIAM_OAUTH_<KIND>_PKCE` | `bool` | 否 | 全部（可选） | 显式开启/关闭 PKCE S256（留空继承预设默认值） |
| `issuer` | `FASTIAM_OAUTH_<KIND>_ISSUER` | `url` | 否 | 高级覆盖 | 显式覆盖 Issuer（Azure AD B2C 需设为实际含租户 GUID 的签发者地址） |
| `auth_url` | `FASTIAM_OAUTH_<KIND>_AUTH_URL` | `url` | 否 | 高级覆盖 / `oidc` / `custom` | 授权跳转端点 |
| `token_url` | `FASTIAM_OAUTH_<KIND>_TOKEN_URL` | `url` | 否 | 高级覆盖 / `oidc` / `custom` | Token 交换端点 |
| `user_info_url` | `FASTIAM_OAUTH_<KIND>_USER_INFO_URL` | `url` | 否 | 高级覆盖 / `oidc` / `custom` | 用户资料接口端点 |
| `jwks_url` | `FASTIAM_OAUTH_<KIND>_JWKS_URL` | `url` | 否 | `apple`, `azure_ad_b2c`, `oidc` | ID Token 验签 JWKS 地址 |
| `github_emails_url` | `FASTIAM_OAUTH_GITHUB_GITHUB_EMAILS_URL` | `url` | 否 | `github`（可选覆盖） | GitHub 已验证主邮箱辅助端点（默认 `https://api.github.com/user/emails`） |
| `bitbucket_emails_url` | `FASTIAM_OAUTH_BITBUCKET_BITBUCKET_EMAILS_URL` | `url` | 否 | `bitbucket`（可选覆盖） | Bitbucket 已确认主邮箱辅助端点（默认 `https://api.bitbucket.org/2.0/user/emails`） |
| `qq_openid_url` | `FASTIAM_OAUTH_QQ_QQ_OPENID_URL` | `url` | 否 | `qq`（可选覆盖） | QQ OpenID 交换辅助端点（默认 `https://graph.qq.com/oauth2.0/me`） |

> **安全保护**：服务端外呼默认禁用回环地址（`AllowLoopback: false`，本地联调需显式开启 `WithAllowLoopback(true)`）；JWKS 与 OIDC Discovery 会合并并发读取；响应无缓存指令时默认缓存 10 分钟，`max-age` 最长 1 小时，遇到 `no-store`、`no-cache` 或 `max-age=0` 不复用缓存。仅 JWKS 对已缓存密钥集中的未知 `kid` 设 10 秒刷新冷却。修改 `client_id`、`tenant`、`domain`、`policy`、`host`、`issuer`、`pkce` 或任意端点（含辅助端点）时，FastIAM 强制要求显式重新提交 `client_secret` / `api_key`，禁止静默复用旧密钥指向新端点。

---

## 三、特殊提供方协议与接入注意事项

- **自定义扩展驱动（`WithDriver`）**：宿主可通过 `oauth2.WithDriver(kind, driver)` 注册自定义协议族 `Driver`，扩展特定厂商的授权参数、令牌交换或资料提取逻辑，无需修改内核源码。
- **Shopify (`shopify`)**：优先从 online 模式令牌响应提取 `associated_user`，否则回退读取 `/admin/api/2025-10/shop.json`。

- **Apple (`apple`)**：授权请求自动附带 `response_mode=form_post`，回调需同时允许 `POST`；`client_secret` 需由 `.p8` 私钥签发 ES256 JWT，用户信息通过 Apple JWKS RS256 校验 `id_token` 提取。
- **X (`x`)**：强制启用 PKCE S256；当提供 `client_secret` 时自动使用 HTTP Basic Auth 请求 `/2/oauth2/token`，留空时作为 PKCE 公开客户端在表单中发送 `client_id`。
- **Slack (`slack`)**：默认采用 Sign in with Slack 的 OIDC 端点（`/openid/connect/authorize`、`/api/openid.connect.token`、`/api/openid.connect.userInfo`），避免 Bot OAuth v2 令牌无法读取用户身份的问题。
- **Azure AD B2C (`azure_ad_b2c`)**：按 `tenant` 与 `policy` 自动推导授权、令牌与 JWKS 端点，并通过 JWKS 校验 `id_token`（含 `emails[]` 声明）；建议在高级设置中将 `issuer` 显式设为 B2C 发现文档中的实际 `issuer`（包含租户 GUID）。
- **GitHub (`github`) & Bitbucket (`bitbucket`)**：不信任公开资料中的未验证邮箱，自动二次请求 `/user/emails` 或 `/2.0/user/emails` 仅采信已确认主邮箱。
- **Dropbox (`dropbox`)**：用户信息接口自动使用 `POST` + `Content-Type: application/json` + 请求体 `null` 调用 `/2/users/get_current_account`。
- **Heroku (`heroku`)**：自动携带 `Accept: application/vnd.heroku+json; version=3`。
- **Yandex (`yandex`)**：自动携带 `Authorization: OAuth <access_token>`。
- **PayPal (`paypal`)**：默认指向生产环境；对接 Sandbox 时覆盖端点为 `https://www.sandbox.paypal.com/webapps/auth/protocol/openidconnect/v1/authorize`、`https://api.sandbox.paypal.com/v1/identity/openidconnect/tokenservice` 与 `https://api.sandbox.paypal.com/v1/identity/openidconnect/userinfo?schema=paypalv1.1`。
- **Withings (`withings`)**：Token 交换自动附带 `action=requesttoken` 并从响应体中提取 `userid`。
- **CERN (`cern`)**：默认指向 CERN 现行 Keycloak OIDC 端点（`https://auth.cern.ch/auth/realms/cern/protocol/openid-connect/*`），替代已下线的旧版 `oauth.web.cern.ch`。

---

## 四、Go 集成示例

```go
// 1. 写入 Realm 级第三方 OAuth 提供方（以 AWS Cognito 为例）
_, err := authSvc.IdPs().UpsertOAuthProvider(ctx, realmID, iam.OAuthIdPInput{
	ID:           "aws_cognito",
	Name:         "Corporate Cognito",
	Kind:         domainid.IdPKindAWSCognito,
	Enabled:      true,
	AutoRegister: true,
	Config: iam.OAuthIdPConfig{
		ClientID:     os.Getenv("FASTIAM_OAUTH_AWS_COGNITO_CLIENT_ID"),
		ClientSecret: os.Getenv("FASTIAM_OAUTH_AWS_COGNITO_CLIENT_SECRET"),
		Domain:       os.Getenv("FASTIAM_OAUTH_AWS_COGNITO_DOMAIN"),
	},
})

// 2. 向宿主管理台输出完整预设目录（含排序、配置说明与参数 KEY）
catalog := authSvc.IdPs().OAuthProviderCatalog()
```
