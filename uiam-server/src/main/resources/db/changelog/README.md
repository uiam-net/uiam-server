# UIAM 数据库 Changelog 指南

> 本文档反映 `db/changelog/` 的当前实际结构（2026-09-03 全量重写后）。
> 重写原则：**全新项目，只保证 fresh-install 路径**（`rebuild-db.sh` 删库后由 Liquibase 全量重建），
> 不维护升级兼容、不做历史数据回填；所有补丁已折叠进建表语句，死代码 DDL 已删除。

## 目录结构

```
db/changelog/
├── db.changelog-master.yaml   # 主入口：按核心->边缘顺序 include 16 个域索引 + 99-data-init
├── indexes/                   # 业务域聚合索引（17 个）
│   ├── 01-tenant.yaml … 16-ip-rule.yaml   # 各业务域的 migration 聚合
│   └── 99-data-init.yaml                   # 所有种子数据的聚合（最后执行）
├── migrations/                # DDL（建表/索引/约束），按业务域分子目录，一文件一表
│   └── 01-tenant/ … 16-ip-rule/           # 共 16 域 62 文件 64 changeSet
└── data/                      # 种子数据（系统元数据，扁平结构，15 个文件）
    └── （详见 data/README.md）
```

**三层 include**：master → `indexes/NN-域.yaml` → `migrations/NN-域/*.yaml`。DDL 先于种子数据；
种子数据全部在 `indexes/99-data-init.yaml` 里聚合，在所有 DDL 完成后执行。
**DDL 文件里禁止携带 insert 种子**，所有种子（含 scope 目录、系统默认配置）统一放 `data/`。

## 业务域（16 个，核心 → 边缘）

master 按下表顺序 include（被依赖方在前）：

| 编号 | 域 | 表数 | 依赖 | 说明 |
|---|---|---|---|---|
| 01 | tenant | 4 | — | 租户（最核心，多租户隔离顶层） |
| 02 | space | 1 | tenant | 工作空间 |
| 03 | identity | 10 | tenant, space | 身份（自然人/成员关系/凭证/用户组/标签/邀请/身份源） |
| 04 | organization | 2 | identity | 组织架构 |
| 05 | application | 9 | tenant, space | 应用（OAuth2 客户端/密钥/密钥轮换/分组/访问策略/scope 目录） |
| 06 | authn | 3 | application | 认证运行时（OAuth2 授权/同意/令牌交换日志） |
| 07 | authz | 6 | identity, organization | 授权（菜单/角色/权限/角色-权限/数据权限/主体-角色） |
| 08 | security | 9 | identity | 账号安全（登录尝试/MFA/设备策略/用户设备/WebAuthn×2/一次性令牌/密码历史/安全告警） |
| 09 | audit | 1 | — | 审计日志（`tenant_code` 自然键是刻意设计：跨租户审计，GLOBAL_UNSCOPED） |
| 10 | connector | 2 | space, identity | 身份连接器（社交登录/SSO 配置与绑定） |
| 11 | notify | 5 | tenant, identity | 通知（公告+已读/模板/Webhook+投递记录） |
| 12 | system-config | 1 | tenant | 系统配置中心 |
| 13 | agent | 2 | application, authz | Agent（MCP 工具 + AIC 智能体身份登记） |
| 14 | metadata | 5 | identity, authz | 扩展元数据（属性/选项/角色覆盖/统一树词条/用户筛选器） |
| 15 | sensitive | 1 | tenant | 敏感词 |
| 16 | ip-rule | 1 | tenant | IP 黑白名单 |
| 99 | data-init | — | 所有域 | 种子数据（非 DDL） |

历史沿革（重写时已处理，勿再引入）：

- 旧 09-dictionary（`sys_dictionary_*` 建了又删）已整域删除，字典能力由 `metadata_taxonomy_terms`（taxonomy=DICT）承接。
- 旧 17-custom-field 建表后 18-metadata 改名的弯路已取直：直接以 `metadata_attributes*` 终名建表。
- 旧 06-authn 里的 application 域表（keys/key_configs/secrets）已移入 05-application；security_* 表与旧 13-security-ext 合并为 08-security。
- 旧 `identity_tags`/`identity_tag_relations` 是**刻意保留**的退役表（数据已迁 LABEL 属性，保留一版供回滚核对，注册表仍在）。

## 命名与编号约定

- **migration 文件**：`{NNN}-{entity}-{operation}.yaml`，如 `001-tenant-create.yaml`。域内从 `001` 起密集编号、无跳号；**一文件一表一主 changeSet**（建表+索引+唯一约束合并），双库差异分支用描述性后缀（如 `002-identity-memberships-extensions-gin-pg` / `-mysql-markran`）。
- **changeSet id**：与所在文件名一致。
- **data changeSet id**：`data-{scope}-{kind}-init-{dbms}`，如 `data-system-permissions-init-mysql` / `-pg`。
- **author**：统一 `uiam`；禁止 `validCheckSum: ANY` 与补丁式 preConditions。

## 双库约定（MySQL + PostgreSQL 必须都跑通）

这是硬规则（见仓库根 `AGENTS.md`）。处理方式：

1. **类型差异**（UUID/JSON 类型与默认值）：每个 migration 文件顶部自带 property + `dbms` 块，列定义引用 `${uuid.type}` / `${uuid.default}`（及需要时的 `${json.type}`）：
   ```yaml
   - property: { name: uuid.type, value: uuid, dbms: postgresql }
   - property: { name: uuid.type, value: char(36), dbms: mysql }
   - property: { name: uuid.default, value: uuidv7(), dbms: postgresql }
   - property: { name: uuid.default, value: (UUID()), dbms: mysql }
   - property: { name: json.type, value: jsonb, dbms: postgresql }
   - property: { name: json.type, value: JSON, dbms: mysql }
   ```
2. **种子数据 upsert 差异**：拆两个 changeSet，靠 `preconditions: [onFail: MARK_RAN, dbms: {type: mysql|postgresql}]` 守卫。MySQL 用 `INSERT IGNORE`、布尔 `1/0`；PG 用 `INSERT ... ON CONFLICT DO NOTHING`、布尔 `TRUE/FALSE`。
3. **方言专属 DDL**：拆两个守卫 changeSet（如 memberships.extensions 的 PG GIN 索引 + MySQL MARK_RAN 跳过）。
4. **禁用**：MySQL-only 函数（`FIND_IN_SET`、`SUBSTRING_INDEX`、反引号、`ON DUPLICATE KEY UPDATE`）、PG-only 语法。

优先使用 Liquibase 可移植 change type（`createTable`、`addColumn` 等），只在必须时用 raw `sql:`。

## 主键与标识模型

- `id`：`BIGINT` Snowflake（业务主键），禁止 autoIncrement。
- `uuid`：独立列，PG 用 `uuid` 类型 + `uuidv7()` 默认，MySQL 用 `char(36)` + `(UUID())`。
  **PG 版本下限：PostgreSQL 18**——`uuidv7()` 是 PG 18 原生函数，PG 16/17 首次迁移即报
  `function uuidv7() does not exist`（2026-09-15 双库活库 fresh-install 验证时确认）。
  低版本 PG 需自行预装 uuidv7 函数或升级。
- 唯一例外：`authn_oauth2_authorization_consents` 是 Spring Authorization Server 兼容表（autoIncrement、无 uuid）。
- fresh-install 后如需回填历史库 uuid，启动时设 `UIAM_UUID_BACKFILL_ENABLED=true`（`UuidBackfillService`，表清单见 `UuidBackfillTableRegistry`）。

## 重走 migration（fresh-install，唯一受支持路径）

标准流程（详见 `scripts/rebuild-db.sh`）：

```bash
cd uiam-server

# 1. 删库重建（默认 PostgreSQL，库名 uiam_test；本机 docker pg 直出 5432，脚本默认值即可）
./scripts/rebuild-db.sh
#   MySQL：DB_TYPE=mysql ./scripts/rebuild-db.sh
#   自定义库：DB_NAME=xxx DB_PREFIX=xxx ./scripts/rebuild-db.sh

# 2. 启动，Liquibase 自动全量执行 master changelog（约 94 个 changeSet、62 张业务表）
./gradlew :uiam-server:bootRun
#   MySQL：SPRING_PROFILES_ACTIVE=dev,mysql ./gradlew :uiam-server:bootRun
#   默认 PG 用 dev,pg profile

# 3.（可选）回填历史库的 uuid 列（fresh-install 不需要）
UIAM_UUID_BACKFILL_ENABLED=true ./gradlew :uiam-server:bootRun

# 4. 触发业务实例初始化（系统租户/管理员/默认空间等，Liquibase 不管这个）
curl -X POST http://localhost:8081/sysv1/system/init -H 'Content-Type: application/json' \
  -d '{"admin_username":"admin","admin_password":"Admin123!","admin_email":"admin@uiam.local","admin_name":"系统管理员","system_name":"UIAM"}'

# 5. 验证
#   SELECT COUNT(*) FROM DATABASECHANGELOG;              -- 应为 94
#   SELECT COUNT(*) FROM databasechangelog WHERE exectype <> 'EXECUTED';  -- MARK_RAN 的双库分支除外
#   SELECT COUNT(*) FROM information_schema.tables WHERE ...;
```

**故障处理**：
- Liquibase 锁：`DELETE FROM DATABASECHANGELOGLOCK;`（或 `DROP TABLE DATABASECHANGELOGLOCK;`）
- 看执行 SQL：`logging.level.liquibase: DEBUG`

## Liquibase 配置（`application.yml`）

```yaml
spring:
  liquibase:
    enabled: true
    change-log: classpath:db/changelog/db.changelog-master.yaml
    drop-first: false            # 默认不删库；重走时用 rebuild-db.sh
    contexts: dev
    clear-checksums: true        # 开发环境清 checksum（允许修正 changeSet），生产慎用
```

方言 profile：
- `application-pg.yml`：`liquibase-schema: ${PG_SCHEMA:public}`
- `application-mysql.yml`：`liquibase-schema: ${MYSQL_DATABASE:uiam_test}`

## 注意事项

1. **全新项目策略**：changeSet 执行后发现问题 → 直接修正并删库重走（`rebuild-db.sh`），不追加修补 changeSet、不写历史回填。
2. **`contexts: dev` 配置存在但无 changeSet 带 `context` 标注**，所有 changeSet 在所有 context 下都执行。
3. **业务实例数据由 `SystemInitService` 创建，不是 Liquibase**。种子里禁止建租户/用户/空间。
4. 新增功能要加菜单/权限时，参照 `data/04-init-feature-permissions.yaml` + `data/13-init-feature-menus.yaml` 的模式（**直接写终态**），并更新 `indexes/99-data-init.yaml` 的 include（权限在菜单前）。
5. 新增表时：在对应域按密集编号加文件（一文件一表）、更新域 index、并在 `TenantScopedTables` 注册租户作用域、`UuidBackfillTableRegistry` 登记回填（如有 uuid 列）。契约测试 `uiam-server/src/test/.../liquibase/` 会自动校验布线/编号/命名/双库约定。

## 相关文档

- `data/README.md` — 种子数据详细约定（权限/菜单/角色分工、双库写法、内置角色权限模型）
- `scripts/rebuild-db.sh` — 重删重建脚本（当前权威，取代旧版 reset 脚本）
- 仓库根 `AGENTS.md` — MySQL/PG 双库硬规则
