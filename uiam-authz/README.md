# UIAM Authorization Module

## 概述

UIAM 授权模块（uiam-authz）提供基于角色的访问控制（RBAC）功能，支持角色管理、用户角色分配、组织角色继承和数据权限控制。

自 2026-09 起引入**多模型权限引擎**：
RBAC / ABAC / ACL 三种授权模型可插拔，每个 space 可绑定自己的模型（默认 rbac）。

## 多模型权限引擎

- **统一判定入口**：`IPolicyDecisionService.decide(request)` —— 按 `tenant_spaces.authz_model`
  解析空间绑定模型（`SpaceModelResolver`，含缓存），路由到对应 `AuthorizationModel` 实现。
- **模型 SPI**：实现 `AuthorizationModel` 接口 + 注册 Spring bean 即接入；新模型零改动判定入口。
- **内置模型**：
  - `rbac`：适配存量角色体系（scope 通配、超管绕过原样保留）；
  - `abac`：`authz_abac_policies` + 沙箱化 SpEL 条件（`AbacConditionEvaluator`，
    subject/resource/env 三命名空间，禁类型引用/构造器/bean 引用/赋值，fail-closed）；
  - `acl`：`authz_acl_entries` 资源级主体直接授权；ABAC/ACL 组合语义均为 deny-override。
- **切面集成**：两套 `@RequiresPermission` 切面在空间绑定 ABAC/ACL 时把权限码判定路由到
  `ModelRoutedPermissionChecker` → 决策引擎；RBAC 绑定与 `uiam.security.permission-gate.enabled`
  kill-switch 行为完全不变。
- **Spring Security 表达式层**：`@PreAuthorize` 同样按模型路由——
  `@authz` SpEL bean（`@PreAuthorize("@authz.hasPermission('doc:read')")`、
  `hasAllPermissions(...)`、`hasResourcePermission('read','document',#uuid)`）与标准
  `PermissionEvaluator`（`hasPermission(#uuid,'document','read')`，经
  `AuthzMethodSecurityConfig` 注册 `MethodSecurityExpressionHandler` 生效）；
  RBAC 空间保留 `PERM_` authorities 快路径（覆盖 M2M），ABAC/ACL 空间策略引擎唯一权威。
- **缓存区**：`authz:space-model` / `authz:abac-policies` / `authz:acl-entries` / `authz:role-conflicts`；管理端写路径负责 evict。
- **管理端点**：
  - `GET/PUT /admv1/spaces/{spaceUuid}/authz-model`
  - `GET/POST /admv1/abac-policies`，`GET/PUT/DELETE /admv1/abac-policies/{uuid}`，
    `POST /admv1/abac-policies/{uuid}/validation`
  - `GET/POST /admv1/acl-entries`，`GET/PUT/DELETE /admv1/acl-entries/{uuid}`
  - `POST /admv1/authz/decisions`（调试/解释专用，非业务放行通道）
- ReBAC（关系型授权）为后续扩展点：新枚举值 + 新 `AuthorizationModel` 实现即可。

## RBAC2 职责分离（SoD）

NIST RBAC 标准的约束层，作用于存量角色体系（与空间绑定模型无关，RBAC/ABAC/ACL 空间一律生效）：

- **数据**：`authz_role_conflicts`——一行 = 一个无序角色对的一种约束（`role_a_id < role_b_id`
  规范序）；`conflict_type` = `ssd`/`dsd`；`tenant_id=0` 行为系统级全局约束；硬删。
- **SSD（静态，分配期）**：`SodConstraintService.assertSsdAllowed` 在四个角色分配通道
  （`assignToUser` / `batchAssignToUsers` / `assignToMachine` / `addUsersToRole`）比对主体
  **生效角色集**（直接 + 组继承，与 JWT 同源），互斥即 `throwError(20029)` 事务回滚；
  access-request 审批经 `assignToUser` 自动覆盖。
- **DSD（动态，激活期）**：`SodConstraintService.filterDsdActivationConflicts` 在
  `SecurityConfig` JWT authorities 组装处裁剪互斥角色——保留 `level` 高者（同 level 保留
  id 小者），落选角色的 `ROLE_`/`PERM_` authorities 一律不注入；查询失败降级为不过滤
  （可用性优先，SSD 始终 fail-closed）。
- **管理端点**：`GET/POST /admv1/role-conflicts`，`GET/PUT/DELETE /admv1/role-conflicts/{uuid}`
  （角色以 uuid 引用；角色对创建后不可改，类型/说明/启用可更新）。
- **基数约束（RBAC2 第三种约束）**：`authz_roles.max_members`（NULL=不限）——
  五个分配通道写库前校验直接持有数（USER+MACHINE）+ 新增量不超上限，超限
  `throwError(20033)` 回滚；组织/组继承不计入（限员限"显式授予"面）。
- 详见 API 文档中的 SoD 约束说明；


## RBAC1 角色继承链

RBAC96 层级层：子角色自动继承父角色（及全部祖先）的权限与 scope。与 RBAC2 合并后
系统构成完整 RBAC3（层级 + 约束）。

- **数据**：`authz_roles.parent_role_id`（单父树，NULL=根角色；有子角色挂靠时拒绝删除）。
- **展开**：`RoleHierarchyExpander`（纯函数，BFS 上溯 + 已见集合防环 + 深度上限 8），
  仓储入口 `RoleRepository.findRolesWithAncestors`。
- **生效面（三处展开点）**：
  - `PermissionCheckService.hasPermission` / `getUserPermissions`——角色集先展开再查权限，
    祖先 scope（system/tenant/space）同样继承参与绕过判定；
  - JWT authorities 组装——DSD 裁剪在前（被裁角色的祖先一并不注入）、层级展开在后，
    祖先的 `ROLE_`/`PERM_` 一并注入；
  - 组织继承角色路径同样可挂父链。
- **管理面**：`CreateRoleReq`/`UpdateRoleReq` 的 `parent_role_uuid`（update 传 null 解绑成根），
  `RoleResp` 回显；校验存在/租户可见/非自身/无环（20030/20031/20032）。
- **与 SoD 的边界**：SSD/DSD 只看持有集合，不沿层级展开——"持有 admin（父是 viewer）"
  不等于"持有 viewer"。
- 详见角色继承 API 文档。

## 核心特性

### 1. 角色管理

- **角色类型**：内置角色（BUILTIN）和自定义角色（CUSTOM）
- **角色状态**：启用/禁用
- **数据权限范围**：
    - ALL（1）：全部数据
    - DEPT_AND_SUB（2）：部门及子部门
    - DEPT_ONLY（3）：仅本部门
    - SELF（4）：仅本人
    - CUSTOM（5）：自定义部门

### 2. 用户角色分配

- 直接给用户分配角色
- 批量分配角色
- 移除用户角色
- 检查用户角色

### 3. 组织角色继承

- 给组织分配角色（TODO）
- 组织成员自动继承组织角色
- 支持主部门和兼职部门

### 4. 数据权限控制

- 基于角色的数据权限范围计算
- 多角色权限合并（取最大权限）
- 缓存支持

## 数据库表

### uiam_roles

角色表，存储角色定义。

```sql
CREATE TABLE uiam_roles (
    id VARCHAR(32) PRIMARY KEY,
    tenant_id VARCHAR(32) NOT NULL,
    name VARCHAR(50) NOT NULL,
    code VARCHAR(50),
    type VARCHAR(20) NOT NULL,
    status INT DEFAULT 1,
    sort INT DEFAULT 0,
    data_scope INT DEFAULT 1,
    data_scope_org_ids TEXT,
    is_default BOOLEAN DEFAULT FALSE,
    description VARCHAR(500),
    remark VARCHAR(500),
    created_at DATETIME,
    UNIQUE KEY uk_tenant_code (tenant_id, code)
);
```

### uiam_subject_roles

主体-角色关联表，统一管理用户角色和组织角色。

```sql
CREATE TABLE uiam_subject_roles (
    id VARCHAR(32) PRIMARY KEY,
    tenant_id VARCHAR(32) NOT NULL,
    subject_type VARCHAR(20) NOT NULL,  -- 'USER' or 'ORGANIZATION'
    subject_id VARCHAR(32) NOT NULL,
    role_id VARCHAR(32) NOT NULL,
    source_type VARCHAR(20) NOT NULL,    -- 'DIRECT' or 'ORGANIZATION'
    source_org_id VARCHAR(32),
    user_id VARCHAR(32),
    created_at DATETIME,
    created_by VARCHAR(32),
    UNIQUE KEY uk_tenant_subject_role_source (tenant_id, subject_type, subject_id, role_id, source_type, source_org_id)
);
```

## API 接口

### 角色管理 API

#### 创建角色

```
POST /api/v1/roles
Content-Type: application/json

{
  "tenantId": "tenant123",
  "name": "管理员",
  "code": "ADMIN",
  "type": "CUSTOM",
  "dataScope": 1,
  "description": "系统管理员"
}
```

#### 更新角色

```
PUT /api/v1/roles/{id}
Content-Type: application/json

{
  "name": "超级管理员",
  "description": "系统超级管理员"
}
```

#### 删除角色

```
DELETE /api/v1/roles/{id}
```

#### 查询角色

```
GET /api/v1/roles/{id}
GET /api/v1/roles/by-code?tenantId={tenantId}&code={code}
GET /api/v1/roles/page?current=1&size=10&tenantId={tenantId}
GET /api/v1/roles/list?tenantId={tenantId}
```

#### 角色分配

```
POST /api/v1/roles/assign-to-user/{userId}
{
  "roleId": "role123",
  "createdBy": "admin"
}

DELETE /api/v1/roles/remove-from-user/{userId}/{roleId}

POST /api/v1/roles/batch-assign
{
  "userIds": ["user1", "user2", "user3"],
  "roleId": "role123",
  "createdBy": "admin"
}
```

#### 角色查询

```
GET /api/v1/roles/by-user/{userId}
GET /api/v1/roles/{roleId}/users
GET /api/v1/roles/check/{userId}/{roleId}
POST /api/v1/roles/check-any/{userId}
["role1", "role2", "role3"]
```

#### 角色统计

```
GET /api/v1/roles/statistics?tenantId={tenantId}
```

### 权限查询 API

```
GET /api/v1/permissions/user/{userId}/roles
GET /api/v1/permissions/user/{userId}/data-scope
GET /api/v1/permissions/user/{userId}/has-role/{roleId}
POST /api/v1/permissions/user/{userId}/has-any-role
["role1", "role2"]
GET /api/v1/permissions/user/{userId}/has-role-code/{roleCode}
POST /api/v1/permissions/user/{userId}/has-any-role-code
["ADMIN", "USER"]
```

## 核心服务

### IRoleService

角色管理服务，提供角色 CRUD 和角色分配功能。

### IPermissionService

权限服务，提供权限查询和数据权限计算功能。

## 设计说明

### 统一的主體-角色表设计

使用 `uiam_subject_roles` 表统一管理用户角色和组织角色，通过 `subject_type` 字段区分：

- `USER`：用户角色
- `ORGANIZATION`：组织角色

通过 `source_type` 字段标识角色来源：

- `DIRECT`：直接分配
- `ORGANIZATION`：组织继承

### 数据权限设计

参考 yudao 项目的设计，支持 5 级数据权限：

1. **全部数据**：拥有所有数据的访问权限
2. **部门及子部门**：拥有本部门及所有子部门的数据权限
3. **仅本部门**：仅拥有本部门的数据权限
4. **仅本人**：仅拥有自己的数据权限
5. **自定义**：拥有指定部门的数据权限

### 权限合并策略

当用户拥有多个角色时，数据权限采用**取最大权限**的策略：

- 按权限级别排序：ALL > DEPT_AND_SUB > DEPT_ONLY > SELF > CUSTOM
- 返回最小级别值（最大权限）

## 依赖关系

```
uiam-authz
├── uiam-core:uiam-core-api (核心API)
├── uiam-dept (组织模块)
└── unilibs-* (通用组件)
```

## TODO

- [ ] 实现组织角色分配功能
- [ ] 实现用户-组织关系管理
- [ ] 完善数据权限拦截器
- [ ] 添加权限注解支持
- [ ] 完善单元测试

## 作者

UIAM Team

## 许可证

Copyright © 2025 UIAM Team
