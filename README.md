# Vouch

**Vouch** 是一个轻量级统一认证与鉴权中心（OpenID Connect 1.0 Provider），采用 **Go + Embed Vue 3 + PostgreSQL** 单二进制架构。

通过标准 **OpenID Connect (OIDC) 1.0** 协议，Vouch 为 Grafana、GitLab、OpenWebUI、ArgoCD 及各类自研业务系统提供统一的账号登录、角色权限控制与应用门户，并内置面向 AI Agent 的 **MCP（Model Context Protocol）** 安全管理端点。

## 核心特性

- **标准 OIDC Provider（IdP）**：完整实现 OpenID Connect 1.0（Discovery、`/.well-known/jwks.json`、RS256 密钥自动生成与多副本持久化、Authorization Code + PKCE / 机密客户端、ID Token、UserInfo、Token Revocation、RP-Initiated Logout）。
- **单二进制交付**：Vue 3 前端通过 `//go:embed` 编译进 Go 可执行文件，后端与数据库迁移脚本一并打包，部署零依赖。
- **极简基础设施**：PostgreSQL 15+ 统一承担用户、角色、应用、OIDC 密钥/令牌、Session 与审计日志持久化，无需引入 Redis。
- **精细化应用权限与角色注入**：支持 `restricted` / `authenticated` / `public` 访问策略、基于角色的权限继承（RBAC）与用户直授覆盖，自动在 ID Token / UserInfo 中注入 `roles`、`groups`、`app_code` 与 `app_role`。
- **内置应用门户与管理后台**：自带登录页、个人应用门户（Launcher）、在线会话管理，以及管理员控制台（用户、角色、应用、权限授权、在线会话、审计日志）。
- **内置 MCP Server**：支持远程 Streamable HTTP（`/mcp`，兼容 OAuth 2.1 动态注册与个人 Token）及 Stdio 模式，供 LLM / Agent 进行异常安全分析与账号权限运维。

## 架构速览

```mermaid
flowchart LR
    U[用户浏览器] --> APP[业务系统 / Grafana / GitLab / 自研应用]
    APP -- "1. OIDC 跳转<br/>GET /oauth/authorize" --> V[Vouch 认证中心<br/>Go + Embed Vue]
    V --> PG[(PostgreSQL 15+<br/>用户 / 角色 / 应用 / OIDC 密钥与令牌)]
    V -- "2. 鉴权并签发授权码 code" --> APP
    APP -- "3. 换取 RS256 ID Token + Access Token<br/>POST /oauth/token & GET /oauth/userinfo" --> V
```

## 技术栈

| 层级 | 选型 | 说明 |
| --- | --- | --- |
| 后端 | Go 1.25、`chi/v5`、`pgx/v5`、`goose` | 标准库风格、零外部 JWT 依赖、低内存占用、静态单文件编译 |
| 前端 | Vue 3、Vite、TypeScript、Tailwind CSS | 零重型 UI 库依赖、产物体积小，通过 `//go:embed` 嵌入后端 |
| 数据库 | PostgreSQL 15+ | 统一承载业务数据、OIDC 签名密钥与令牌、Session 与审计日志 |
| 反向代理 | Caddy / Nginx | 负责 TLS 终结与反向代理至 Vouch |

## 文档导航

| 文档 | 内容说明 |
| --- | --- |
| [OIDC Provider 接入指南](docs/oidc.md) | 标准 OpenID Connect 1.0 端点、RS256 JWKS 密钥管理、Claims/角色映射与 Grafana / OpenWebUI 接入示例 |
| [MCP 接入与安全分析指南](docs/mcp.md) | 远程 HTTP `/mcp` 与 `vouch mcp` Stdio 接入方式、异常分析/账号/权限工具与 Prompt 说明 |
| [数据库设计](docs/database.md) | ER 关系图、PostgreSQL 建表 DDL、索引设计与迁移方案 |
| [工程结构与开发路线](docs/project-structure.md) | Monorepo 目录规划、前后端开发联调与单二进制构建流程 |
