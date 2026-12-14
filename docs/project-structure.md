# 工程结构与开发路线

本文档定义 Vouch 的代码仓库目录规范、前后端联调与单二进制构建方式，以及分阶段迭代计划。

## 1. 最终技术选型

在既定技术栈（Go 1.22+ / Vue 3 + Vite + TS / PostgreSQL 15+ / Caddy）下，具体选型如下：

| 类别 | 选型方案 | 理由 |
| --- | --- | --- |
| HTTP 路由 | `go-chi/chi/v5` | 与标准库 `net/http` 完全兼容，中间件清晰，写 Forward Auth 与 `embed` 静态资源回退无黑盒 |
| 数据库驱动 | `jackc/pgx/v5`（`pgxpool`） | Go 生态事实标准的 PG 原生驱动，支持 `UUID`/`INET`/`JSONB` 等原生类型与高性能连接池，配合显式 SQL 清晰可控 |
| 数据库迁移 | `pressly/goose/v3`（embed SQL + `pgx/v5/stdlib`） | 将 `migrations/*.sql` 嵌入二进制，程序启动时自动执行迁移 |
| 密码哈希 | `golang.org/x/crypto/argon2`（Argon2id） | 抗 GPU/ASIC 暴力破解，Go 官方扩展包 |
| 配置加载 | 环境变量为主（支持本地 `.env`） | 适配 Caddy + systemd / 容器部署，12-Factor 友好 |
| 结构化日志 | 标准库 `log/slog` | Go 原生内置，零额外依赖，支持 JSON/文本输出 |
| 前端 UI | Vue 3 + Vite + TypeScript + Tailwind CSS（纯手写轻量组件）+ Pinia + Vue Router | 无重型组件库包袱、构建快、风格完全可控，嵌入 Go 二进制后整体体积极小 |
| 入口网关 | 首期以 **Caddy**（`forward_auth`）为主，保留 Nginx 兼容配置 | 服务器已部署 Caddy，自动 HTTPS + `forward_auth` 配置极简 |

---

## 2. 仓库目录规划

```text
vouch/
├── cmd/
│   └── vouch/
│       └── main.go                 # 程序入口：加载配置、执行迁移、启动 HTTP 服务与后台清理协程
├── internal/
│   ├── config/                     # 配置结构体与校验（端口、PG DSN、Cookie 域、信任代理等）
│   ├── database/                   # PG 连接池初始化与迁移执行
│   ├── model/                      # 领域实体定义（User, App, Grant, Session, AuditLog）
│   ├── repository/                 # 数据访问层（PostgreSQL 查询）
│   ├── service/                    # 核心业务逻辑
│   │   ├── auth_service.go         # 登录、登出、密码校验、Session 续期与吊销
│   │   ├── verify_service.go       # Forward Auth 校验逻辑（应用匹配 + 权限判定）
│   │   ├── user_service.go         # 用户管理
│   │   ├── app_service.go          # 受保护应用管理与规则匹配
│   │   └── audit_service.go        # 审计日志异步/同步记录
│   ├── handler/                    # HTTP Handler（按 auth / verify / portal / admin 拆分）
│   ├── middleware/                 # 请求日志、恢复、限流、管理端鉴权、CSRF 校验、可信代理处理
│   ├── security/                   # Argon2id 哈希、随机 Token 生成、Redirect 白名单校验
│   └── server/                     # 路由组装与静态资源（embed SPA）托管
├── migrations/                     # SQL 迁移文件（通过 embed 打包进二进制）
│   └── 00001_init.sql
├── web/                            # Vue 3 + Vite + TypeScript 前端工程
│   ├── embed.go                    # //go:embed all:dist 导出 fs.FS
│   ├── package.json
│   ├── vite.config.ts
│   └── src/
│       ├── api/                    # 后端接口封装
│       ├── router/                 # 路由配置（登录、门户、403、后台管理）
│       ├── stores/                 # Pinia 状态管理（当前用户信息等）
│       ├── views/
│       │   ├── LoginView.vue       # 统一登录页
│       │   ├── ForbiddenView.vue   # 403 无权限提示页
│       │   ├── PortalView.vue      # 个人应用导航页（已授权应用入口）
│       │   ├── ProfileView.vue     # 修改密码、查看/踢出个人在线会话
│       │   └── admin/              # 管理员控制台
│       │       ├── UsersView.vue
│       │       ├── AppsView.vue
│       │       ├── GrantsView.vue
│       │       ├── SessionsView.vue
│       │       └── AuditLogsView.vue
│       └── components/
├── deploy/                         # 部署示例配置
│   ├── caddy/Caddyfile.example
│   ├── nginx/vouch.conf.example
│   ├── systemd/vouch.service
│   └── docker-compose.yml
├── docs/                           # 项目文档
├── Makefile                        # 常用构建/开发/迁移命令
├── Dockerfile                      # 多阶段构建（Node 构建前端 -> Go 构建静态二进制 -> Distroless/Alpine）
└── README.md
```

---

## 3. 前端嵌入与开发联调方案

### 3.1 `//go:embed` 单二进制打包

在 `web/embed.go` 中嵌入前端构建目录：

```go
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var distFS embed.FS

func DistFS() (fs.FS, error) {
	return fs.Sub(distFS, "dist")
}
```

服务端静态资源路由规则：
- `/api/*`、`/healthz`、`/readyz` 走后端 API 路由；
- 其余路径优先匹配 `dist` 中的静态文件（如 `/assets/*`、`favicon.ico`）；
- 若文件不存在且路径不以 `/api/` 开头，回退返回 `index.html`（支持 Vue Router History 模式，例如 `/login`、`/forbidden`、`/admin/users`）。

### 3.2 本地开发联调

- **前端热更新**：运行 `pnpm --dir web dev`（监听 `5173`），在 `vite.config.ts` 中将 `/api` 代理至本地 Go 服务（`http://127.0.0.1:8080`）。
- **后端调试**：运行 `go run ./cmd/vouch`；若尚未构建 `web/dist`，可保留一个占位 `web/dist/.gitkeep` 或通过 `Makefile` 一键构建。
- **网关本地模拟**：本地开发可直接使用 Caddy 监听 `*.localhost` 或单端口多路径，快速验证 `forward_auth` 链路。

### 3.3 构建流程（Makefile 规划）

```makefile
.PHONY: web-build build dev clean

web-build:
	cd web && pnpm install --frozen-lockfile && pnpm build

build: web-build
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/vouch ./cmd/vouch

dev-api:
	go run ./cmd/vouch

dev-web:
	cd web && pnpm dev
```

---

## 4. 前端页面规划

| 页面路径 | 访问权限 | 核心功能 |
| --- | --- | --- |
| `/login` | 公开 | 用户名/密码登录，支持 `redirect` 参数校验与回跳；已登录则直接跳转目标页或 `/portal` |
| `/forbidden` | 已登录 | 展示“无权访问目标应用”提示，显示当前登录账号、目标应用名、返回应用门户或切换账号按钮 |
| `/portal` | 已登录 | 个人应用导航页，卡片式展示当前用户有权限访问的所有应用，点击直达 |
| `/profile` | 已登录 | 修改密码、查看自身活跃 Session 列表（IP/UA/最近活跃时间）并手动下线设备 |
| `/admin/users` | 超级管理员 | 创建/编辑/禁用用户、重置密码 |
| `/admin/apps` | 超级管理员 | 配置受保护应用（域名/路径匹配规则、入口地址、启用状态、是否公开访问） |
| `/admin/grants` | 超级管理员 | 为用户分配/撤销应用权限及对应 `role`（如 `admin` / `editor` / `viewer`） |
| `/admin/sessions` | 超级管理员 | 查看全站在线会话、强制踢出指定用户或会话 |
| `/admin/audit` | 超级管理员 | 按用户、动作、时间范围筛选审计日志 |

---

## 5. 分阶段开发路线（Roadmap）

### Phase 1：MVP 核心闭环（可用）
- [ ] 初始化 Go 工程、配置加载、PG 连接与 `00001_init.sql` 自动迁移
- [ ] 首次启动自动创建初始超级管理员（通过环境变量或控制台输出随机密码）
- [ ] 实现基础认证接口：`/api/auth/login`、`/api/auth/logout`、`/api/auth/me`
- [ ] 实现核心鉴权接口：`/api/auth/verify`（支持子域名与路径匹配、角色返回、401/403 区分）
- [ ] 实现最小 Vue 3 前端（登录页、403 页、基础管理页）并打通 `//go:embed` 单文件编译
- [ ] 提供 Caddy 与 Nginx 联调示例，跑通至少 2 个独立后端应用的鉴权

### Phase 2：完整管理台与安全加固（生产可用）
- [ ] 完善管理台 CRUD（用户、应用、权限分配、在线会话强退）
- [ ] 个人应用门户（`/portal`）与个人中心（改密、设备管理）
- [ ] 安全机制补齐：登录频率限制、Open Redirect 白名单、CSRF 防护、Session 滑动续期与后台定期清理
- [ ] 审计日志记录与查询界面
- [ ] 单元测试与集成测试（覆盖应用路由匹配、权限判定、Cookie 与 Redirect 安全边界）

### Phase 3：演进与扩展能力（按需）
- [ ] 应用匹配规则缓存（内存短 TTL 缓存 + 写操作主动失效），进一步降低 `/api/auth/verify` DB 压力
- [ ] 支持用户组（Group）批量授权，减少人多应用多时的配置成本
- [ ] 支持 MFA（TOTP 双因素认证）
- [ ] 可选 Redis Session 后端（高并发或多实例场景通过接口切换）
- [ ] 按需扩展 OIDC / OAuth2 Provider 能力，兼容无法走 Forward Auth 的第三方系统（如 Grafana、GitLab）
