# Liquibase 初始化数据目录

本目录存放 UIAM 系统的**系统元数据种子**（`tenant_id=0` 的定义模板）。结构是**扁平**的，没有子目录。所有文件由 `indexes/99-data-init.yaml` 在全部 DDL migrations 完成后统一 include 执行。

> 2026-09-03 重写：全部种子**直接写终态**——历史上的 fix（04）、插入后改名（15→17、16→18）、
> 历史回填（23）已折叠或删除；`uiam_scopes` 与 `sys_configs` 的内联种子从 DDL 文件移入本目录。
> 存活行的 id/uuid/内容与重写前保持一致（SystemInitService 按角色 code、菜单按 parent_id 依赖这些 id）。

## 设计分工：Liquibase vs SystemInitService

| 谁负责 | 管什么 | 特征 |
|---|---|---|
| **Liquibase（本目录）** | 系统元数据：权限定义、菜单结构、内置角色模板、scope 目录、系统默认配置 | `tenant_id=0`、固定 id、固定 UUIDv7、跨环境一致、随代码版本化 |
| **SystemInitService（运行时，`POST /sysv1/system/init`）** | 业务实例：system 租户、管理员用户、默认空间、默认组织、角色分配、OAuth2 登录客户端 | 环境相关（管理员密码、系统名）、可重新初始化 |

**禁止**在 Liquibase 种子里创建业务实例（租户/用户/空间），**禁止**在元数据文件里使用动态值，**禁止**在本目录写 UPDATE/DELETE（全新安装只插入终态）。

## 文件清单与编号约定

编号分段：`01-08` 权限与平台目录种子、`10-14` 菜单、`20-23` 角色、`24` Agent 模板、`25` 角色权限矩阵、`26` 批次权限码增量（含矩阵重绑）。

| 文件 | 编号段 | 内容 |
|---|---|---|
| `01-init-system-permissions.yaml` | 权限 | 系统级权限（`system:tenant:*` 等，id 100001+） |
| `02-init-space-permissions.yaml` | 权限 | 空间级权限（user/role/org/application/connector/audit CRUD，id 300001+） |
| `03-init-tenant-permissions.yaml` | 权限 | 租户级权限（space/settings/sessions/scheduler 等，id 200001+） |
| `04-init-feature-permissions.yaml` | 权限 | 新功能权限（外部成员/职位账号/安全类/集成类/配额/邀请/系统配置，id 300040+/100015+） |
| `05-init-attribute-permissions.yaml` | 权限 | 扩展属性 `tenant:attribute:*`（id 300100-300105）+ 字典词条 `tenant:taxonomy_term:*`（id 300106-300110） |
| `06-init-scopes.yaml` | 平台目录 | 平台级预置 scope 六枚（openid/profile/email/offline_access/crm.read/crm.write，tenant_id=0） |
| `07-init-system-configs.yaml` | 平台目录 | 系统默认配置三项（login.allow_self_signup 等，id 1001-1003） |
| `08-init-app-templates.yaml` | 平台目录 | 应用模板目录 11 条（gitlab/gitea/grafana/jenkins/nextcloud/outline/feishu/dingtalk 启用 + confluence-dc/jira-dc/github-ec SAML 占位停用，spec 2026-09-08 §七） |
| `10-init-space-menus.yaml` | 菜单 | 空间级菜单（仪表盘/身份中心/应用管理/权限控制/安全合规/审计/工具） |
| `11-init-tenant-menus.yaml` | 菜单 | 租户级菜单（空间配置/租户配置） |
| `12-init-system-menus.yaml` | 菜单 | 系统级菜单（系统配置/系统运维，仅 system_admin；已退役的「字典管理」不再种入） |
| `13-init-feature-menus.yaml` | 菜单 | 新功能菜单（含「集成中心」一级目录 + 12 个功能菜单） |
| `14-init-attribute-menus.yaml` | 菜单 | 「系统运维 > 扩展属性」`/system/attributes` + 「字典词条」`/system/taxonomy-terms` |
| `20-init-system-roles.yaml` | 角色 | `system_admin`（`all_permissions_scope=system`，id 100001） |
| `21-init-space-roles.yaml` | 角色 | `space_admin`（`all_permissions_scope=space`，id 300001） |
| `22-init-tenant-roles.yaml` | 角色 | `tenant_admin`（`all_permissions_scope=tenant`，id 200001） |
| `23-init-tenant-provisioner.yaml` | 角色 | `tenant_provisioner`（`all_permissions_scope=NULL`，id 400001）+ `system:tenant:provision` 权限（id 100020） |
| `24-agent-templates-seed.yaml` | Agent 模板 | 首批系统内置 Agent 模板 `external-consumer`/`customer-service`（tenant_id=0，id 9003000000000000xx） |
| `25-init-role-permission-matrix.yaml` | 角色权限矩阵 | 三内置角色的 `authz_role_permissions` 显式绑定（system_admin 149 行 / tenant_admin 129 行 / space_admin 101 行，permission-gate 收敛 Task 2） |
| `26-init-p12-permissions.yaml` | 权限 + 矩阵 | P12 权限码补标批次：60 个新权限码（system 32 / tenant 28，id 100021-100052 / 200022-200049）+ 三角色矩阵幂等重绑（system_admin 全类别 / tenant_admin category<>'system' / space_admin category='space'；绑定后基线 209/157/101 行） |
| `27-init-identity-permissions.yaml` | 权限 + 矩阵 | P13 述人端点 4 个权限码（tenant 类，id 200050-200053）+ system_admin/tenant_admin 补绑 |
| `28-init-job-permissions.yaml` | 权限 + 矩阵 | 任务中心 sysv1/jobs 管理端点 3 个权限码（system 类，id 100056-100058：create/update/trigger）+ system_admin 补绑（system 类码不绑 tenant_admin） |
| `31-init-tool-provider-permissions.yaml` | 权限 + 矩阵 | UTIS v1 工具提供方管理面 6 个权限码（tenant 类，id 200058-200063：list/create/update/delete/rotate_secret/sync）+ system_admin/tenant_admin 补绑；其中 `sync` 仅锚点预置，消费它的管理端点本版本未实现 |

### 执行顺序（见 `indexes/99-data-init.yaml`）

权限（01→05）→ 平台目录（06→08）→ 菜单（10→14）→ 角色（20→23）→ Agent 模板（24）→ 角色权限矩阵（25）→ 批次权限码增量（26→28）。编号顺序即执行顺序。

## 双库写法约定（MySQL + PostgreSQL）

每个种子文件写**两个 changeSet**，靠 `preconditions` + `dbms` 守卫：

- **MySQL changeSet**：`id: data-{scope}-{kind}-init-mysql`，`preconditions: [onFail: MARK_RAN, dbms: {type: mysql}]`，用 `INSERT IGNORE`，布尔写 `1/0`
- **PG changeSet**：`id: data-{scope}-{kind}-init-pg`，`preconditions: [onFail: MARK_RAN, dbms: {type: postgresql}]`，用 `INSERT ... ON CONFLICT DO NOTHING`（有具名唯一键时写明冲突键），布尔写 `TRUE/FALSE`

## 内置角色权限模型

三个内置角色靠 `authz_roles.all_permissions_scope` 字段在运行时展开权限（`PermissionServiceImpl.getUserPermissions`）：

- `system_admin`（scope=`system`）→ `findAllActive()` 返回全部权限
- `tenant_admin`（scope=`tenant`）→ 全部权限减去 `category=system`
- `space_admin`（scope=`space`）→ 仅 `category=space`

自 permission-gate 收敛（Task 2，`25-init-role-permission-matrix.yaml`）起，三个模板角色在
`authz_role_permissions` 里有**与 scope 展开面严格一致的显式绑定种子**（system_admin 149 行 /
tenant_admin 129 行 / space_admin 101 行，按权限类别 JOIN 生成，随 01-05/23 号权限种子自动扩面；
id = role_id×1000000+permission_id，uuid = `0196a5a1-0000-7000-8000-`+该联结 id（恒 12 位十进制），
双库确定性一致）。
运行时 scope 展开语义不变；矩阵种子是声明式基线，供门禁收敛（显式绑定面）与对账使用。
幂等靠唯一键 `uk_role_permissions_role_permission`：MySQL `INSERT IGNORE`、PG `ON CONFLICT DO NOTHING`，
增量库已有的运行时绑定不会被覆盖。

第四个内置角色 `tenant_provisioner`（`23-init-tenant-provisioner.yaml`，企业开通编排守卫，spec 2026-09-07 A5）是上述模型的**例外**：`all_permissions_scope=NULL`，不参与矩阵种子，访问控制仅依赖 `ROLE_tenant_provisioner` authority 判定（SecurityConfig matcher + `@PreAuthorize`），种子里的 `system:tenant:provision` 权限行只是未来细粒度锚点，不参与守卫。

菜单可见性靠 `authz_menus.rule`（权限码）与用户权限码精确字符串匹配（`MenuService.getMenusByPermissions`）。所以新增菜单时：① 在权限种子插权限码；② 在菜单种子把 `rule` 设为该权限码，`system_admin` 自动可见。

## 数据权限（authz_role_data_permissions，2026-11-01 启用）

表早已建好但长期零读写，权限三件套批（2026-11-01）起作为**角色数据范围**的运行时存储启用——**运行时可写，不进本目录种子**（每个角色至多一行通用档，由 `RoleDataPermissionRepository.replaceGenericScope` 删旧插新维护；角色删除时级联清理）：

- `resource_type = '*'` 通用档：数据范围对角色持有的全部资源生效，首期不按资源分档；
- `scope_type` 存 `DataScopeEnum.name`（`ALL`/`DEPT_AND_SUB`/`DEPT_ONLY`/`SELF`/`CUSTOM`）；
- `scope_value` 仅 CUSTOM 使用：JSON 数组字符串，元素为组织 uuid（TEXT 列，MySQL/PG 双库安全）。

合并与执行语义（`PermissionServiceImpl.getUserDataScope` + `DataPermissionAspect`，详台账 §十五）：
多角色取最宽（min level）；scope 驱动角色（system/tenant/space）恒 ALL；**角色未配置数据范围时按存量语义返回 ALL**——dataScope=1 时代的可见面，存量租户不静默收窄；DEPT 档经组织模块解析主组织（isPrimary 优先）并按物化路径展开子树，无主组织/展开为空降级 SELF；CUSTOM 合并各角色组织集去重，空集降级 SELF。切面在结果层过滤（List/PageResult 行过滤、单对象 403、分页 total 保持过滤前值），配置失败 fail-closed。

## 新增功能时的检查清单

1. 在 `data/` 新增权限种子文件（参照 `04-init-feature-permissions.yaml`），id 避开现有段（查现有文件上界）
2. 在 `data/` 新增菜单种子文件（参照 `13-init-feature-menus.yaml`），`parent_id` 引用现有目录菜单，`rule` 填上面新增的权限码
3. 在 `indexes/99-data-init.yaml` 加 include（权限在菜单前）
4. MySQL/PG 两个 changeSet 都写，preconditions + dbms 守卫
5. 重走 migration 验证（见顶层 `db/changelog/README.md`）

## 相关文件

- `../indexes/99-data-init.yaml` — 本目录的编排入口
- `../db.changelog-master.yaml` — 主 changelog（先跑 migrations 再跑本目录）
- `uiam-server/.../service/SystemInitService.kt` — 业务实例初始化（`POST /sysv1/system/init`）
- `uiam-authz/.../service/MenuService.kt` — 菜单可见性判定逻辑
- `uiam-authz/.../service/impl/PermissionServiceImpl.kt` — scope 驱动的权限计算
