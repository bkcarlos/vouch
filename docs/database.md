# 数据库设计（PostgreSQL 15+）

Vouch 使用 PostgreSQL 15+ 统一存储用户、应用、授权关系、Session 会话及审计日志，无需额外引入 Redis。

## 1. ER 关系概览

```mermaid
erDiagram
    users ||--o{ sessions : "拥有"
    users ||--o{ user_app_grants : "被授权"
    apps  ||--o{ user_app_grants : "控制访问"
    users ||--o{ audit_logs : "产生"

    users {
        uuid id PK
        varchar username UK
        varchar email UK
        varchar display_name
        text password_hash
        varchar status
        boolean is_super_admin
        timestamptz last_login_at
        timestamptz created_at
        timestamptz updated_at
    }

    apps {
        uuid id PK
        varchar code UK
        varchar name
        text description
        varchar match_host
        varchar match_path_prefix
        varchar access_mode
        varchar default_role
        varchar home_url
        varchar icon_url
        boolean show_in_portal
        boolean enabled
        int sort_order
        timestamptz created_at
        timestamptz updated_at
    }

    user_app_grants {
        uuid id PK
        uuid user_id FK
        uuid app_id FK
        varchar role
        timestamptz created_at
        timestamptz updated_at
    }

    sessions {
        uuid id PK
        char token_hash UK
        uuid user_id FK
        inet ip_address
        text user_agent
        timestamptz expires_at
        timestamptz last_active_at
        timestamptz revoked_at
        timestamptz created_at
    }

    audit_logs {
        bigint id PK
        uuid actor_id FK
        varchar actor_username
        varchar action
        varchar target_type
        varchar target_id
        inet ip_address
        text user_agent
        jsonb metadata
        timestamptz created_at
    }
```

---

## 2. 核心表 DDL

以下 DDL 可直接作为初始迁移文件 `migrations/00001_init.sql` 使用（PostgreSQL 13+ 已内置 `gen_random_uuid()`，无需额外扩展）：

```sql
-- 1. 用户表
CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        VARCHAR(64)  NOT NULL,
    email           VARCHAR(255),
    display_name    VARCHAR(128) NOT NULL DEFAULT '',
    password_hash   TEXT         NOT NULL,
    status          VARCHAR(16)  NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'disabled')),
    is_super_admin  BOOLEAN      NOT NULL DEFAULT FALSE,
    last_login_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    -- 用户名限制为安全 ASCII 字符，便于直接放入 X-User-Name 响应头
    CONSTRAINT chk_users_username_format CHECK (username ~ '^[a-zA-Z0-9._-]{2,64}$')
);

-- 忽略大小写的唯一约束（避免 Alice 与 alice 冲突）
CREATE UNIQUE INDEX uq_users_username_lower ON users (LOWER(username));
CREATE UNIQUE INDEX uq_users_email_lower    ON users (LOWER(email)) WHERE email IS NOT NULL AND email <> '';
CREATE INDEX idx_users_status               ON users (status);

-- 2. 受保护应用表
CREATE TABLE apps (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code              VARCHAR(64)  NOT NULL,
    name              VARCHAR(128) NOT NULL,
    description       TEXT         NOT NULL DEFAULT '',
    -- 匹配规则：支持精确域名（如 app1.yourdomain.com）或 '*' 匹配任意域名
    match_host        VARCHAR(255) NOT NULL,
    -- 路径前缀：必须以 '/' 开头（如 '/' 表示整站，'/app1' 表示子路径）
    match_path_prefix VARCHAR(255) NOT NULL DEFAULT '/',
    -- 访问模式：restricted(需显式授权) / authenticated(任意已登录用户) / public(允许匿名)
    access_mode       VARCHAR(16)  NOT NULL DEFAULT 'restricted'
                      CHECK (access_mode IN ('restricted', 'authenticated', 'public')),
    -- authenticated 模式下未单独授权用户的默认角色
    default_role      VARCHAR(64)  NOT NULL DEFAULT 'user',
    -- 门户跳转入口 URL（如 https://app1.yourdomain.com）
    home_url          VARCHAR(512) NOT NULL DEFAULT '',
    icon_url          VARCHAR(512) NOT NULL DEFAULT '',
    show_in_portal    BOOLEAN      NOT NULL DEFAULT TRUE,
    enabled           BOOLEAN      NOT NULL DEFAULT TRUE,
    sort_order        INT          NOT NULL DEFAULT 100,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_apps_code UNIQUE (code),
    CONSTRAINT uq_apps_match_rule UNIQUE (match_host, match_path_prefix),
    CONSTRAINT chk_apps_path_prefix CHECK (match_path_prefix LIKE '/%')
);

CREATE INDEX idx_apps_enabled_host ON apps (enabled, match_host);

-- 3. 用户-应用权限映射表
CREATE TABLE user_app_grants (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id      UUID        NOT NULL REFERENCES apps(id)  ON DELETE CASCADE,
    -- 在该应用中透传给下游 X-User-Role 的角色值（如 admin / editor / viewer）
    role        VARCHAR(64) NOT NULL DEFAULT 'user',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_user_app_grants UNIQUE (user_id, app_id)
);

CREATE INDEX idx_user_app_grants_app_id  ON user_app_grants (app_id);
CREATE INDEX idx_user_app_grants_user_id ON user_app_grants (user_id);

-- 4. 会话表（替代 Redis）
CREATE TABLE sessions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Cookie 中随机 Token 的 SHA-256 十六进制摘要（64 字符）
    token_hash      CHAR(64)    NOT NULL,
    user_id         UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_address      INET,
    user_agent      TEXT        NOT NULL DEFAULT '',
    expires_at      TIMESTAMPTZ NOT NULL,
    last_active_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_sessions_token_hash UNIQUE (token_hash)
);

-- 用于按用户查询/批量吊销会话，以及后台定期清理过期会话
CREATE INDEX idx_sessions_user_active ON sessions (user_id, expires_at) WHERE revoked_at IS NULL;
CREATE INDEX idx_sessions_expires_at  ON sessions (expires_at);

-- 5. 审计日志表
CREATE TABLE audit_logs (
    id              BIGSERIAL PRIMARY KEY,
    actor_id        UUID        REFERENCES users(id) ON DELETE SET NULL,
    actor_username  VARCHAR(64) NOT NULL DEFAULT '',
    action          VARCHAR(64) NOT NULL,   -- 如 auth.login / auth.login_failed / user.create / grant.update
    target_type     VARCHAR(32) NOT NULL DEFAULT '',
    target_id       VARCHAR(64) NOT NULL DEFAULT '',
    ip_address      INET,
    user_agent      TEXT        NOT NULL DEFAULT '',
    metadata        JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at DESC);
CREATE INDEX idx_audit_logs_actor_id   ON audit_logs (actor_id, created_at DESC);
CREATE INDEX idx_audit_logs_action     ON audit_logs (action, created_at DESC);
```

---

## 3. 核心查询与性能考量

### 3.1 Forward Auth 热路径查询

每次 `/api/auth/verify` 仅需极轻量的查询：

1. **校验 Session 与用户状态（1 次主键/唯一索引 JOIN）**：
   ```sql
   SELECT
       s.id AS session_id,
       s.expires_at,
       s.last_active_at,
       u.id AS user_id,
       u.username,
       u.display_name,
       u.email,
       u.status,
       u.is_super_admin
   FROM sessions s
   JOIN users u ON u.id = s.user_id
   WHERE s.token_hash = $1
     AND s.revoked_at IS NULL
     AND s.expires_at > NOW();
   ```
2. **匹配目标应用**：
   - 应用数量通常在数个到数百个之间，可直接按 `match_host` 查库，或在内存中维护短 TTL（如 10 秒）缓存 + 管理端变更时主动清除，降低 DB 读压力。
3. **校验应用权限**：
   - 若用户 `is_super_admin = true`：允许访问所有已启用应用，若存在显式 Grant 则使用 Grant 的 `role`，否则默认透传 `super_admin`（或 `admin`，可配置）；
   - 若普通用户：通过 `uq_user_app_grants (user_id, app_id)` 唯一索引点查角色。

### 3.2 Session 写放大控制与定期清理

- **避免每次请求都写 `last_active_at`**：
  仅当 `NOW() - s.last_active_at > 5 分钟` 时，才异步/轻量执行一次 `UPDATE sessions SET last_active_at = NOW(), expires_at = ... WHERE id = $1`，大幅减少 PostgreSQL 行版本更新与 autovacuum 负担。
- **后台清理协程**：
  Vouch 进程内启动定时任务（如每 15 分钟执行一次），分批删除已过期或已吊销超过保留期（如 24 小时）的会话记录：
  ```sql
  DELETE FROM sessions
  WHERE expires_at < NOW() - INTERVAL '1 hour'
     OR (revoked_at IS NOT NULL AND revoked_at < NOW() - INTERVAL '24 hours');
  ```
- **为什么不使用 `UNLOGGED` 表**：
  虽然 PostgreSQL `UNLOGGED` 表写性能更高，但在数据库异常崩溃或主从流复制场景下会清空表数据导致全员掉线。配合 5 分钟节流更新后，普通 WAL 表已完全满足轻量级与中型团队的吞吐需求且更安全。

---

## 4. 数据迁移与初始化策略

- **迁移工具**：使用 `pressly/goose`，将 `migrations/*.sql` 通过 `//go:embed` 打包进 Vouch 二进制。程序启动时自动检查并应用未执行的迁移（可通过配置 `AUTO_MIGRATE=false` 关闭以便手动控制）。
- **初始化超级管理员（Bootstrap）**：
  - 程序启动时若检测到 `users` 表为空：
    - 若配置了 `VOUCH_INIT_ADMIN_USER` 与 `VOUCH_INIT_ADMIN_PASSWORD`，自动创建初始超级管理员；
    - 若未配置密码，自动生成高强度随机密码并仅在首次启动日志中打印一次，提示管理员登录后立即修改。
