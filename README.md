# BYOD 中台参考实现

这是一个 Go 服务，提供考试控制平面、管理员后台和考试源站代理。浏览器与服务端的接口契约位于 `openapi.yaml`，管理员 UI 使用生成的 TypeScript client。

## 浏览器故障诊断

默认关闭。控制面接收同源考试壳及原生诊断凭证的结构化事件，按白名单重新构造 Sentry envelope。数据面仅支持可选的分钟聚合。事件入口不刷新考试心跳，凭证、去重和队列位于单个控制面进程的内存中。

Helm 的 `diagnostics.enabled` 与 `diagnostics.metrics` 分别控制故障转发和内部统计。启用时将 `diagnostics.existingSecret` 指向含 `dsn` 的 Secret。默认试点模式还需要逗号分隔的 `user-ids`。显式设置 `diagnostics.allUsers=true` 后，所有已登录用户均可上报，另开放受限的 `POST /v1/browser/diagnostics/startup` 接收安装阶段和登录前故障。直接部署时对应 `BYOD_DIAGNOSTICS_ENABLED`、`BYOD_DIAGNOSTIC_METRICS`、`BYOD_DIAGNOSTICS_ALL_USERS`、`BYOD_SENTRY_DSN` 和 `BYOD_DIAGNOSTIC_USER_IDS`。

安装及登录前事件只接受指定版本的枚举，拒绝 Cookie、Authorization、Referer 和自定义字段。安装阶段的正常结果使用 info 级别，故障使用 error。该入口由服务端生成事件编号，不能作为可信安装量凭据。升级版本时须同步更新 `diagnostics.go` 中登录前版本白名单、OpenAPI 和测试。已登录的考试诊断需要用户会话和 CSRF 或短期诊断凭证。普通考试窗口可用 `--byod-disable-diagnostics` 关闭。运行 `node --test exam-ui/diagnostics.test.mjs` 验证实际嵌入的考试壳。

## 用户行为时间线

平台管理员从 [用户管理](https://exam.cs.ac.cn/admin/users) 搜索用户，点「时间线」查看最近 30 天的记录。单用户地址为 `/admin/users/{userId}/timeline`。接口 `GET /admin/api/users/{userId}/timeline?page=1` 每页最多 100 条，时间倒序，按 `has_more` 翻页。只允许平台管理员查看当前身份提供方的用户。

- 在 [性能追踪](https://exam.cs.ac.cn/admin/traces) 控制「交卷」和「用户行为时间线」。全量诊断模式才关联用户。关闭关联后不再为新 Trace 附加账号、安装和作答标识，已记录的审计和历史索引保留。
- 控制面按登录账号生成 Sentry 用户编号。使用 `user.id` 查询该账号的 Trace。安装器与 Grips 桥用同一个随机安装编号，服务端只向 Sentry 发送派生的 `installation_id`。同一台机器的安装事件可能出现在多个账号的时间线中。启动事件需通过同一标签页的临时编号关联，换账号时清除。安装记录和启动信号不能证明使用者身份。
- 考试事件用服务端核验后的 `exam.id` 和 `attempt.id` 关联，原始会话编号不发送到 Sentry。每次操作各有独立 Trace。交卷耗时为浏览器收到响应前的等待时间，实际交卷以服务端记录为准。页面审计记录打开和离开，首次答题还需要考试源站提供事件。
- PostgreSQL 的 `byod_trace_links` 只索引 Sentry 入口接收的 Trace，按 30 天窗口展示，转发工作线程按小时清理过期索引。Sentry 采样、过滤或过期可能导致链接没有数据。URL 和页面内容均不写入此索引。未升级客户端的历史 Trace 无法反向绑定。

## 启动

```bash
go run ./cmd/byod-server --listen 127.0.0.1:8787 \
  --exam-origin https://exam.cs.ac.cn \
  --upstream https://127.0.0.1:9000
```

没有 IdP 配置时可使用开发认证适配器完成浏览器联调（固定 subject 为
`oidc:dev-student-42`，不要用于生产）：

```bash
go run ./cmd/byod-server --dev-auth --listen 127.0.0.1:8787 \
  --exam-origin https://exam.cs.ac.cn --upstream https://127.0.0.1:9000
```

生产 OIDC 使用 `--oidc-issuer`、`--oidc-client-id`、`--oidc-client-secret` 和
`--oidc-redirect-url`（也可通过 `BYOD_OIDC_*` 环境变量提供）。

当 issuer 配置为 `https://connect.cs.ac.cn` 时，BYOD Browser 的
`grips://login` 会在普通 profile 中打开 `/browser/login`。中台生成一次性的
state 和 PKCE challenge，再跳转到 discovery 文档中的 authorization endpoint；
考试启动时的 authorization-code + PKCE 跳转会复用该 profile 的 Connect SSO
cookie。中台只在服务端交换 code 并校验 ID token，不读取、复制或下发 Connect
cookie。
生产启动还必须设置非空的 `BYOD_POLICY_SECRET`；只有显式启用 `--dev-auth` 时才
会使用开发密钥。

生产环境的每场考试通过管理后台写入 PostgreSQL。每场考试由服务端生成不可变的 UUID 主键 `id`；管理员填写独立的考试名称 `name` 和用户标签 `hashtag`，后者可修改且不参与内部关联。`base_url` 是考试开始后要打开的完整 HTTPS 页面 URL，例如 `https://cs101.gbu.edu.cn/paper/category/exam`；透明 tunnel 只使用它的 host/port 拨号，路径和查询参数由浏览器打开页面时使用，不做 TLS termination。`--upstream` 仅作为没有数据库记录时的本地开发回退值。

管理后台按浏览器本地时区显示、编辑考试时间。未修改的时间保留原始精度。调用 PATCH 时，省略起止时间字段会保留原值，显式传入 `null` 会清除对应时间限制。

考试状态由后端维护。新建考试为 `draft`，需要单独发布。已发布考试改期后，后端按新时间立即判断状态，开考前为 `scheduled`，考试期间为 `active`，到达截止时间后为 `ended`。延长已结束考试的截止时间可以重新开放考试，已有交卷记录和已结束的会话保持不变。只改名称或策略不会重新开放考试。管理端不能直接写入 `state`。

每场考试的策略可以通过 `--policy-file` 或 `BYOD_POLICY_FILE` 覆盖，格式参考
[`policy.example.json`](policy.example.json)。中台会强制覆盖 `exam_id` 和
`allowed_origins`，并对最终文档重新签名。

透明 tunnel 的目标由签名策略中的 `tunnel_hosts` 显式控制：它是只包含精确域名的
数组，例如 `["cs101.gbu.edu.cn", "minio.cs101.gbu.edu.cn"]`。只有列表中的 HTTPS
host 会走 tunnel；列表为空时所有请求都不走 tunnel，Base URL 不会自动加入。
不要把 `allowed_origins` 当作 tunnel 配置，它只控制考试期间允许的顶层导航。

## Helm 部署

```bash
helm lint helm/byod-server
helm upgrade --install byod helm/byod-server \
  --set image.repository=registry.example.com/byod-server \
  --set image.tag=0.1.0 \
  --set examOrigin=https://exam.cs.ac.cn \
  --set upstream=http://exam-upstream:9000 \
  --set policySecret.existingSecret=byod-secrets \
  --set oidc.existingSecret=byod-oidc
```

访问 `/admin/` 打开控制中心，所有身份均使用 Connect OIDC 登录。权限不是互斥角色：平台管理员由 `platform_admin` 能力授予，可管理全局用户和所有考试；考试管理员通过 `byod_exam_admins` 单独绑定到某场考试，只能管理该考试；普通用户是全局用户目录中的基础身份，也可以同时拥有上述任一能力和考试参加资格。首次部署通过 `BYOD_ADMIN_EMAILS`（Helm 的 `adminEmails`）指定可自动成为平台管理员的已验证邮箱。
后台提供考试、全局用户、考试管理员、考试参加资格、session 和审计日志管理。管理员可以先按邮箱建立用户，再把用户加入考试名单或授予某场考试的管理员能力；只有启用且已通过 OIDC 绑定的用户可以参加，空名单也按拒绝参加处理。用户首次 OIDC 登录后会保存 `nickname` 和 `picture` claim，并在用户目录、考试名单和管理员列表中展示。

批量把所有启用的普通用户加入一场考试，可使用
[`scripts/add-all-students-to-exam.sh`](scripts/add-all-students-to-exam.sh)。脚本默认只预览，确认后加 `--apply`；它只插入尚未存在的参加者记录，不会覆盖或撤销已有记录，并会写入审计日志：

```bash
./scripts/add-all-students-to-exam.sh 2fad0191-a522-4f23-8607-1a1717ebdbdd
./scripts/add-all-students-to-exam.sh --apply 2fad0191-a522-4f23-8607-1a1717ebdbdd
```

生产环境应使用已有 Secret、开启 TLS Ingress，并关闭 `devAuth`；chart 默认的
策略密钥为空，未配置 Secret 的 Pod 会直接退出，避免意外使用公共开发密钥。考试、学生名单、session 和事件存储在 PostgreSQL 中；请设置 `database.existingSecret` 和 `admin.existingSecret`。`migration.enabled` 默认为 true，Deployment 会先运行同版本镜像的 `--migrate` init container，迁移成功后才启动主容器。管理后台位于 `/admin/`，使用 shadcn 风格的响应式控制台；前端 API 客户端由 `openapi.yaml` 自动生成。
数据面使用 **VLESS v0（encryption=none、flow 为空、TCP）over XHTTP packet-up over HTTPS**。
XHTTP 路径固定为 `/v1/xhttp/`，与控制面共用现有 HTTPS 入口；内部使用独立
Deployment/Service（各自监听 8787）。不再创建独立公网 TCP listener、LoadBalancer、
NodePort，也不根据客户端 IP 下发地址。
浏览器仅把 `tunnel_hosts` 中的 HTTPS 主机交给原生 XHTTP socket，其他请求保持正常路径。

Ingress 必须按路径前缀转发 GET `/v1/xhttp/{session}` 和 POST
`/v1/xhttp/{session}/{sequence}`，关闭该路径的缓存、响应缓冲和短请求超时；
CDN/Ingress 的流式响应和 idle timeout 需单独验证。保持单副本；扩容前必须让同一
XHTTP session 的所有请求落到同一实例，TCP 连接级粘性不足以保证这一点。

同一镜像支持 `--role=control|data|all`（`all` 为本地合并测试模式）。Helm 固定部署：

- `byod-byod-server`：control，登录、考试管理、策略及凭证；拒绝 XHTTP 路径。
- `byod-byod-server-data`：data，只暴露 XHTTP 和健康检查；不加载 OIDC discovery、
  客户端密钥、管理员 token 或策略签名密钥。仅需要数据库、OIDC issuer 和 host 策略。

两者共用 PostgreSQL，数据面每 2 秒重新检查凭证、会话、名单、考试时间及目标白名单。
数据库出错时关闭连接；心跳只更新 active 会话的时间，不推进考试状态机。
控制面的 idle 判断读取持久化心跳并原子检查过期条件，旧快照不能覆盖新心跳。
控制面启动时及每 10 秒扫描全部未结束 Session（含历史数据库记录）。无心跳超过
`session.max_idle_seconds` 后自动置为 `ended`，同一事务撤销凭证并记录
`session_expired` 事件；默认 300 秒（5 分钟），可在管理后台的“浏览器策略 →
会话与心跳 → 无心跳自动结束（秒）”中按考试设置 5–3600 秒，不能小于心跳间隔。
旧考试显式设置的值保持不变，恢复继承配置后使用服务端默认值。
这只结束该 Session，不写入学生交卷记录；考试仍开放且学生未交卷时可以建立新
Session。旧 Session 不可被迟到心跳、代理重连或管理员恢复操作重新激活。
正常存活的 XHTTP 流仍每 2 秒更新持久化心跳，即使暂时没有业务数据也不会超时。
此超时规则不代表实时连接数；`active` 在断线到超时之间仍可能存在。
控制面重启不会关闭数据面的流。两个 Deployment 暂时均为单副本、Recreate；
数据面升级会中断已有连接，扩容及无损滚动升级需另行实现 transport UUID 路由。

`tunnel-ticket` 返回密码学随机的临时 VLESS UUID，数据库只保存其哈希，绑定
活跃考试会话及有效期。它不是用户 UUID、考试 UUID 或长期账户密码。服务端检查
目标白名单，暂停/交卷/到期会关闭已有连接并拒绝新连接。外层 HTTPS 不可省略；
Istio 只终止外层 TLS，源站 TLS 仍由 Chromium 校验并端到端保持。

互通测试（不依赖测试环境以外的服务器）：

```bash
go test -race ./...
BYOD_XRAY_BINARY=/path/to/xray go test -race -run XrayInterop -v .
# 只针对隔离测试数据库；验证双进程鉴权/心跳/撤销，不要指向生产数据库：
BYOD_TEST_DATABASE_URL='postgres://postgres@localhost:5432/byod_test?sslmode=disable' go test -race ./...
```

第二项会启动独立 Xray 客户端，用 `network=xhttp`、`mode=packet-up`、
`encryption=none` 访问 BYOD inbound，并校验双层 TLS 和考试撤销。当前不支持
stream-up、stream-one、UDP、Mux、Vision 或 XHTTP 的自定义 header/cookie 分片模式。

## 可视化考试策略

管理后台的新建/编辑考试不再要求管理员输入策略 JSON。全屏、额外允许的网站、
Tunnel hosts、心跳与空闲时间，以及兼容策略均使用表单配置。网站列表填写 origin
（如 `https://iaaa.gbu.edu.cn`）；Tunnel hosts 只填写主机名，二者互不隐式添加。
未覆盖的项目继承服务端配置；明确的空列表与继承不同，未知扩展字段会保留。

注意：现有浏览器权限、禁止协议及自定义违规处理有些仍是协议预留，编辑器会逐项
标注“仅保存并下发，当前版本未按该项执行”，本次 UI 改动不增加原生强制执行能力。

前端回归（Node 22.6+；浏览器测试 mock API，不连接生产或修改考试数据）：

```bash
cd admin-ui
npm ci
npm run typecheck
npm test
npx playwright install chromium
npm run test:ui
npm run build
```

`PLAYWRIGHT_CHROMIUM_EXECUTABLE` 可指定已有测试用 Chromium 的路径。

## GitHub Actions / GHCR

`release.yml` 会在 `v*` tag 上运行镜像构建和 Helm chart 发布；`ci.yml` 会在每次提交时重新生成并校验 Go/TypeScript 客户端：

```text
ghcr.io/bit-precise/byod-server:<tag>
oci://ghcr.io/bit-precise/charts/byod-server:<chart-version>
```

工作流使用 `GITHUB_TOKEN` 和 `packages: write` 权限。`v0.1.0` 会发布版本
`0.1.0`；普通 `main` 推送使用 `0.0.0-ci.<run-number>` chart 版本。

镜像构建阶段会先执行 `admin-ui` 的 OpenAPI client 生成和 production build，再把
UI 嵌入 Go 二进制；干净 checkout 不依赖本地 `dist` 文件。

学生考试入口不再使用考试码。管理后台保存考试并配置参加名单后，学生在浏览器
打开裸 `grips://exam/`，完成 Connect OIDC 登录；浏览器调用
`GET /v1/exams/available`，只展示该身份被分配的考试，随后以选中的 `exam_id`
创建作答 session。认证可在开始时间前完成，但 `/start` 直到 `starts_at` 才会成功；
到达 `ends_at` 后在线 session 和 tunnel 都会失效。数据库中的旧 `exam_code` 列仅
为迁移兼容保留，不会返回给浏览器或管理员 API。

获取考试配置：

```bash
curl http://127.0.0.1:8787/course-101/.well-known/byod-configuration
```

配置中的 `policy.document` 是 canonical JSON，`policy.signature` 是使用 `BYOD_POLICY_SECRET` 生成的 HMAC-SHA256。`document.browser` 包含禁止切后台、禁止新标签页、禁止 DevTools、打印/下载/剪贴板等 SEB 风格基线项；`require_fullscreen` 控制进入浏览器窗口全屏，和 `lock_fullscreen` 同时为 `true` 时拦截 Esc、F11 及菜单退出全屏；浏览器必须在进入限制模式前验证签名、`key_id`、考试 ID 和目标 origin。

## 浏览器联调协议

服务启动后可用 `GET /healthz` 或 `GET /readyz` 检查状态；响应中的 `oidc` 字段
表示已配置真实 OIDC 或开发认证适配器。

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/browser/login` | 启动浏览器级 Connect authorization-code + PKCE 登录 |
| GET | `/v1/exams/available` | 按当前 OIDC 身份列出被分配的考试 |
| GET | `/{exam_id}/.well-known/byod-configuration` | 读取 OIDC、策略和考试代理信息 |
| POST | `/v1/sessions` | 创建会话，返回登录 URL 和会话 ID |
| GET | `/oidc/callback` | OIDC 回调；服务端交换 code，不把 IdP token 返回浏览器 |
| GET | `/v1/sessions/{id}` | 查询认证和策略状态 |
| POST | `/v1/sessions/{id}/start` | 原子地激活考试会话 |
| POST | `/v1/sessions/{id}/heartbeat` | 更新浏览器存活时间；无心跳超过配置时长（默认 300 秒）自动结束 Session，不计为交卷 |
| POST | `/v1/sessions/{id}/end` | 撤销会话，考试结束后解锁 |
| POST | `/v1/exams/{exam_id}/complete` | 正式交卷；写入完成记录并禁止同一学生再次进入 |
| POST | `/v1/sessions/{id}/violations` | 上报切后台、DevTools 等违规；严重违规会将会话置为 `suspended` |
| GET | `/v1/sessions/{id}/events` | 读取本次作答的追加式事件审计记录 |
| POST | `/v1/sessions/{id}/tunnel-ticket` | 为 active session 签发考试窗口内有效的 tunnel ticket；随机 VLESS UUID 在 TTL 内可复用；session suspend/end 后失效 |
| ANY | `/{exam_id}/{path}` | 旧 HTTP Bearer 代理（仅兼容联调，透明 tunnel 不使用） |

管理员 API（均需 OIDC 管理员 session 和 CSRF token）：

| 方法 | 路径 | 用途 |
|---|---|---|
| GET/POST | `/admin/api/exams` | 列出/创建考试 |
| POST | `/admin/api/exams/{id}/publish` | 发布考试并根据时间窗口设置 scheduled/active |
| GET/PATCH/DELETE | `/admin/api/exams/{id}` | 查看/编辑/删除考试及策略 |
| GET | `/admin/api/sessions` 或 `/admin/api/exams/{id}/sessions` | 查看在线作答 session |
| GET/POST | `/admin/api/sessions/{id}` | 查看或暂停/恢复 session |
| GET | `/admin/api/events` | 查询全局审计事件 |
| GET/POST | `/admin/api/users` | 按邮箱查询/预先建立全局用户；GET 支持 `page`（从 1 开始）和 `page_size`（默认 50，最大 100），例如 `?page=2&page_size=50`；响应数组保持兼容，并通过 `X-Total-Count`、`X-Page`、`X-Page-Size`、`X-Has-More` 返回分页信息。旧客户端也可继续使用 `limit`/`offset` |
| GET/PATCH | `/admin/api/users/{user_id}` | 查看、启停用户和调整 `platform_admin` 能力 |
| GET/PUT/DELETE | `/admin/api/exams/{id}/participants/{user_id}` | 从全局用户目录配置考试参加资格 |
| POST | `/admin/api/exams/{id}/participants/{user_id}/reset-completion` | 撤销误交卷记录；保留原 session/审计记录，学生下次进入会创建新 session |
| GET | `/admin/api/exams/{id}/admins` | 查看该考试管理员 |
| PUT/DELETE | `/admin/api/exams/{id}/admins/{user_id}` | 授予/撤销该考试管理员能力（平台管理员） |
| GET | `/admin/api/user-audit` | 查询用户和权限审计日志 |

会话接口使用 `Authorization: Bearer <browser_session_token>`。服务端不会信任浏览器自行提交的用户身份。旧 HTTP Bearer 代理（仅兼容联调）可生成
`X-BYOD-Subject`/`X-BYOD-Session`，透明 BYOD Tunnel 数据面不终止 TLS、也不注入
任何源站 header；它只按服务端签发的 ticket 选择数据库中的源站。

中台对 `Origin: grips://exam` 提供显式 CORS（含 credentials 和预检），其他
Web 页面来源不会被允许调用会话接口。

## 联调流程

1. 浏览器打开 `grips://exam/`，在当前标签页跳转 Connect OIDC 完成登录。
2. 浏览器用登录态读取 `/v1/exams/available`，只展示后台分配给该用户的考试（使用 UUID `id` 作为内部引用，同时展示考试名称和 `hashtag`）；学生不再输入考试码。
3. 学生选择考试后，浏览器用 UUID `exam_id` 调用 `POST /v1/sessions` 创建已认证的作答 session。
4. 考试未开始时落地页倒计时等待；考试开始后必须点击确认按钮，浏览器才请求 `/start`，调用 tunnel-ticket API，并将 `tunnel_hosts` 列出的 HTTPS 请求通过 VLESS/XHTTP 转发，然后打开配置的完整页面 URL；服务端不会终止或修改源站 TLS。
5. 退出链接对应 `GET /{exam_id}/end` 或 `POST /{exam_id}/complete`；服务端立即撤销代理凭证，浏览器清理本地限制状态。
