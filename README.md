# Vouch

**Vouch** 是一个轻量级统一认证与鉴权中心（Unified Authentication & Authorization Center），采用 **Go + Embed Vue 3 + PostgreSQL + Forward Auth** 架构。

通过网关层的正向鉴权（Nginx `auth_request` / Caddy `forward_auth`），Vouch 为多个独立业务系统提供统一的登录入口、会话管理与应用级权限控制，实现**业务系统零侵入改造**，并支持从“单机多端口”平滑演进至“多机内网部署”。

## 核心特性

- **单二进制交付**：Vue 3 前端通过 `//go:embed` 编译进 Go 可执行文件，后端与数据库迁移脚本一并打包，部署零依赖。
- **业务零侵入**：网关拦截所有请求并向 Vouch 校验身份，通过后剥离客户端伪造头并注入可信 `X-User-*` 请求头，下游服务无需接入 SDK。
- **极简基础设施**：PostgreSQL 15+ 同时承担用户/应用/权限持久化与 Session 存储，前期无需引入 Redis。
- **精细化应用匹配与权限**：支持按子域名（`app1.yourdomain.com`）或路径前缀（`yourdomain.com/app1`）匹配受保护应用，并按应用授予细粒度角色。
- **双模式应用接入（Forward Auth + 标准 OIDC）**：同一套「应用配置 / 角色 / 权限 / 门户」体系同时支持零侵入网关 Forward Auth 与标准 OpenID Connect 1.0 Provider（RS256 JWKS 自动持久化、Discovery、授权码 + PKCE / 机密客户端、UserInfo、Token Revocation、RP-Initiated Logout），可直接为 Grafana、GitLab、OpenWebUI 等应用提供统一登录与角色注入。
- **内置应用导航与管理后台**：自带登录页、个人应用门户（Launcher）、在线会话管理，以及管理员控制台（用户、角色、应用、授权、审计日志）。
- **平滑演进**：从单机多服务起步，后续可无缝扩展到多机内网、读写分离或按需引入 Redis 缓存层。

## 架构速览

```mermaid
flowchart LR
    U[用户浏览器] --> GW[统一网关<br/>Caddy / Nginx]
    GW -- "1. Forward Auth<br/>GET /api/auth/verify<br/>(Cookie + 原始 Host/URI)" --> V[Vouch 认证中心<br/>Go + Embed Vue]
    V --> PG[(PostgreSQL 15+<br/>用户 / 权限 / Session)]
    V -- "2a. 200 OK<br/>X-User-Id / Name / Role" --> GW
    V -- "2b. 401 未登录" --> GW
    V -- "2c. 403 无权限" --> GW
    GW -- "3. 清除伪造头并透传真实身份头" --> APP1[业务系统 A]
    GW --> APP2[业务系统 B]
```

## 技术栈

| 层级 | 选型 | 说明 |
| --- | --- | --- |
| 后端 | Go 1.22+、`chi/v5`、`pgx/v5`（`pgxpool`）、`goose` | 标准库风格、低内存占用、静态单文件编译 |
| 前端 | Vue 3、Vite、TypeScript、Tailwind CSS（手写轻量组件） | 零重型 UI 库依赖、产物体积小，通过 `//go:embed` 嵌入后端 |
| 数据库 | PostgreSQL 15+ | 统一承载业务数据、Session 与审计日志 |
| 入口网关 | Caddy（首期主推 `forward_auth`），兼容 Nginx（`auth_request`） | 负责 TLS 终结、请求拦截与身份头透传 |

## 文档导航

| 文档 | 内容说明 |
| --- | --- |
| [架构与安全设计](docs/architecture.md) | 整体架构、Forward Auth 完整链路、Cookie 与域名策略、安全防护及演进路线 |
| [数据库设计](docs/database.md) | ER 关系图、PostgreSQL 建表 DDL、索引设计、Session 清理与迁移方案 |
| [API 接口规范](docs/api.md) | Forward Auth 鉴权接口、登录/门户自服务接口、后台管理接口及错误码约定 |
| [网关集成与部署指南](docs/gateway.md) | Caddy / Nginx 配置模板（子域名与路径模式）、下游接入规范、环境变量与部署方式 |
| [OIDC Provider 接入指南](docs/oidc.md) | 标准 OpenID Connect 1.0 端点、RS256 JWKS 密钥管理、Claims/角色映射与 Grafana/OpenWebUI 接入示例 |
| [MCP 接入与安全分析指南](docs/mcp.md) | 远程 HTTP `/mcp` 与 `vouch mcp` Stdio 接入方式、异常分析/账号/权限 17 个工具与 Prompt 说明 |
| [工程结构与开发路线](docs/project-structure.md) | Monorepo 目录规划、前后端开发联调与单二进制构建流程、分阶段迭代计划 |
