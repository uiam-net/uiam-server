# UIAM Core 模块定义

> 定义 Core 模块的边界、职责和与其他模块的关系

## 1. 概述

### 1.1 Core 是什么？

**Core** 是 UIAM 系统的**身份底座**和**租户架构**模块，负责管理整个系统最核心的领域概念：

- **谁**（Identity）- 全局唯一身份
- **在哪**（Tenant/Space）- 租户与工作空间
- **关系**（Membership）- 身份与租户/空间的从属关系

### 1.2 设计原则

| 原则 | 说明 |
|------|------|
| **最小核心** | Core 只包含被所有其他模块依赖的最基础概念 |
| **无业务逻辑** | Core 不包含认证、授权、审计等具体业务逻辑 |
| **高内聚低耦合** | Core 内部紧密关联，外部模块通过接口依赖 |

### 1.3 核心口号

> **Core 回答：系统中有谁？他们在哪里？**
>
> 认证、授权、审计等问题交给其他模块。

---

## 2. 模块边界

### 2.1 Core 包含的领域 ✅

| 领域 | 核心实体 | 职责 |
|------|----------|------|
| **Identity（身份）** | `IdentityEntity` | 全局唯一身份标识，跨租户存在 |
| **Tenant（租户）** | `TenantEntity`, `TenantConfigEntity`, `TenantDomainEntity` | 最高隔离级别，代表企业/组织 |
| **Space（空间）** | `SpaceEntity` | 租户下的工作空间，支持 EIAM/CIAM 模式 |
| **Membership（成员关系）** | `MembershipEntity` | 身份-租户-空间的多对多关系 |
| **Dictionary（字典）** | `DictionaryTypeEntity`, `DictionaryDataEntity` | 系统通用字典数据 |
| **Credential（凭证）** | `CredentialEntity` | 身份凭证（密码、OAuth 等） |
| **Device（设备）** | `UserDeviceEntity`, `DevicePolicyEntity` | 用户设备管理 |
| **OAuth2 Client** | `OAuth2ClientEntity` | OAuth2 客户端配置 |

### 2.2 Core 不包含的领域 ❌

| 领域 | 所属模块 | 说明 |
|------|----------|------|
| **认证（Authentication）** | `uiam-authn` | 登录验证、Token 管理、MFA |
| **授权（Authorization）** | `uiam-authz` | 权限、角色、资源访问控制 |
| **审计（Audit）** | `uiam-audit` | 操作日志、安全审计 |
| **组织架构（Department）** | `uiam-dept` | 部门、组织树、用户组 |
| **连接器（Connector）** | `uiam-connector` | 外部身份源集成（微信、钉钉等） |
| **协议（Protocol）** | `uiam-protocol` | OAuth2/OIDC/SAML 协议实现 |

---

## 3. 核心领域详解

### 3.1 Identity（身份）

**定义**：全局唯一的用户身份标识，独立于任何租户存在。

```
┌─────────────────────────────────────────────────────────────┐
│                      Identity                                │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  id: Long              # 全局唯一标识               │    │
│  │  username: String      # 全局用户名（可选）          │    │
│  │  primaryEmail: String  # 主邮箱（全局唯一）          │    │
│  │  primaryPhone: String  # 主手机号（全局唯一）        │    │
│  │  displayName: String   # 显示名称                   │    │
│  │  avatarUrl: String     # 头像                       │    │
│  │  status: Int           # 状态                       │    │
│  └─────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
```

**特点**：
- 一个 Identity 可以属于多个 Tenant（通过 Membership）
- Identity 是跨租户的，不绑定特定租户
- 用户删除 Identity 即删除所有租户下的身份

### 3.2 Tenant（租户）

**定义**：最高隔离级别，代表一个企业或组织。

```
┌─────────────────────────────────────────────────────────────┐
│                       Tenant                                 │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  id: Long              # 租户ID                     │    │
│  │  code: String          # 租户代码（唯一）            │    │
│  │  name: String          # 租户名称                   │    │
│  │  type: String          # SYSTEM/ENTERPRISE/TRIAL    │    │
│  │  status: Int           # 状态                       │    │
│  │  expireTime: DateTime  # 过期时间                   │    │
│  │  quotaUsers: Int       # 用户配额                   │    │
│  │  quotaSpaces: Int      # 空间配额                   │    │
│  └─────────────────────────────────────────────────────┘    │
│                                                              │
│  ┌────────────────────┐  ┌────────────────────┐             │
│  │  TenantConfig      │  │  TenantDomain      │             │
│  │  租户配置 KV       │  │  租户域名          │             │
│  └────────────────────┘  └────────────────────┘             │
└─────────────────────────────────────────────────────────────┘
```

**特点**：
- 租户是计费和配额的基本单位
- 租户之间数据完全隔离
- 支持 SaaS 多租户模式

### 3.3 Space（空间）

**定义**：租户下的工作空间，是实际业务发生的场所。

```
┌─────────────────────────────────────────────────────────────┐
│                       Space                                  │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  id: Long              # 空间ID                     │    │
│  │  tenantId: Long        # 所属租户                   │    │
│  │  code: String          # 空间代码（租户内唯一）      │    │
│  │  name: String          # 空间名称                   │    │
│  │  mode: String          # eiam/ciam 模式             │    │
│  │  status: Int           # 状态                       │    │
│  │  enableOrganization    # 是否启用组织架构           │    │
│  │  enablePermission      # 是否启用权限管理           │    │
│  │  passwordPolicy        # 密码策略配置               │    │
│  │  passkeyConfig         # Passkey 配置               │    │
│  └─────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
```

**特点**：
- EIAM/CIAM 模式配置在 Space 级别（非 Tenant 级别）
- 一个租户可以有多个空间
- 空间之间可以有不同的认证策略

### 3.4 Membership（成员关系）

**定义**：Identity 与 Tenant/Space 的多对多关系。

```
┌─────────────────────────────────────────────────────────────┐
│                     Membership                               │
│  ┌─────────────────────────────────────────────────────┐    │
│  │  id: Long              # 关系ID                     │    │
│  │  identityId: Long      # 身份ID                     │    │
│  │  tenantId: Long        # 租户ID                     │    │
│  │  spaceId: Long         # 空间ID（可选）             │    │
│  │  username: String      # 租户内用户名               │    │
│  │  memberType: String    # STANDARD/ADMIN/EXTERNAL   │    │
│  │  status: Int           # 状态                       │    │
│  │  isPrimary: Boolean    # 是否为主要成员关系         │    │
│  └─────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
```

**特点**：
- 一个 Identity 可以在多个 Tenant 中拥有 Membership
- Membership 决定了用户在特定租户/空间的角色和权限
- `isPrimary` 标记用户的主要工作租户

---

## 4. 实体清单

### 4.1 核心实体（Core Domain）

| 实体 | 表名 | 包路径 | 领域 |
|------|------|--------|------|
| `IdentityEntity` | `identity_identities` | `domain.entity` | Identity |
| `MembershipEntity` | `identity_memberships` | `domain.entity` | Membership |
| `TenantEntity` | `tenant_tenants` | `domain.entity` | Tenant |
| `TenantConfigEntity` | `tenant_configs` | `domain.entity` | Tenant |
| `TenantDomainEntity` | `tenant_domains` | `domain.entity` | Tenant |
| `SpaceEntity` | `tenant_spaces` | `domain.entity` | Space |
| `DictionaryTypeEntity` | `sys_dict_types` | `domain.entity` | System |
| `DictionaryDataEntity` | `sys_dict_data` | `domain.entity` | System |

### 4.2 支撑实体（Supporting）

| 实体 | 表名 | 包路径 | 领域 |
|------|------|--------|------|
| `CredentialEntity` | `identity_credentials` | `domain.entity` | Identity |
| `UserDeviceEntity` | `user_devices` | `domain.entity` | Device |
| `DevicePolicyEntity` | `device_policies` | `domain.entity` | Device |
| `OAuth2ClientEntity` | `oauth2_clients` | `domain.entity` | OAuth2 |

### 4.3 可迁移实体（待讨论）

| 实体 | 当前位置 | 建议迁移到 | 理由 |
|------|----------|------------|------|
| `ConnectorEntity` | `uiam-core` | `uiam-connector` | 外部连接器属于连接器模块 |

---

## 5. 模块关系

### 5.1 依赖关系图

```
                    ┌─────────────────┐
                    │   uiam-server   │ (启动模块)
                    └────────┬────────┘
                             │
         ┌───────────────────┼───────────────────┐
         │                   │                   │
         ▼                   ▼                   ▼
   ┌───────────┐       ┌───────────┐       ┌───────────┐
   │ uiam-authn│       │ uiam-authz│       │ uiam-audit│
   │  (认证)   │       │  (授权)   │       │  (审计)   │
   └─────┬─────┘       └─────┬─────┘       └─────┬─────┘
         │                   │                   │
         └───────────────────┼───────────────────┘
                             │
                             ▼
                    ┌─────────────────┐
                    │   uiam-core     │  ← 核心模块
                    │ (身份/租户/空间) │
                    └─────────────────┘
                             │
         ┌───────────────────┼───────────────────┐
         │                   │                   │
         ▼                   ▼                   ▼
   ┌───────────┐       ┌───────────┐       ┌───────────┐
   │uiam-connector│    │  uiam-dept│       │uiam-protocol│
   │  (连接器)   │     │ (组织架构)│       │  (协议)    │
   └─────────────┘     └───────────┘       └─────────────┘
```

### 5.2 模块职责对比

| 模块 | 核心职责 | 依赖 Core | Core 依赖它 |
|------|----------|-----------|-------------|
| `uiam-core` | 身份、租户、空间、成员关系 | - | - |
| `uiam-authn` | 认证、Token、MFA | ✅ | ❌ |
| `uiam-authz` | 权限、角色、资源 | ✅ | ❌ |
| `uiam-audit` | 操作日志、审计 | ✅ | ❌ |
| `uiam-dept` | 部门、组织、用户组 | ✅ | ❌ |
| `uiam-connector` | 外部身份源 | ✅ | ❌ |
| `uiam-protocol` | OAuth2/OIDC/SAML | ✅ | ❌ |

---

## 6. API 层次

### 6.1 Core API（uiam-core-api）

提供核心服务的接口定义和 DTO：

```
uiam-core-api/
├── src/main/kotlin/net/uiam/core/
│   ├── service/
│   │   ├── identity/       # 身份服务接口
│   │   ├── tenant/         # 租户服务接口
│   │   ├── space/          # 空间服务接口
│   │   └── user/           # 用户服务接口
│   ├── domain/
│   │   ├── enums/          # 枚举定义
│   │   ├── query/          # 查询参数
│   │   ├── req/            # 请求 DTO
│   │   └── resp/           # 响应 DTO
│   └── context/            # 上下文（TenantContext 等）
```

### 6.2 Core Biz（uiam-core-biz）

提供核心服务的实现：

```
uiam-core-biz/
├── src/main/kotlin/net/uiam/core/
│   ├── controller/         # REST 控制器
│   │   ├── tenant/         # 租户管理
│   │   ├── space/          # 空间管理
│   │   └── user/           # 用户管理
│   ├── service/impl/       # 服务实现
│   ├── domain/
│   │   ├── entity/         # 数据库实体
│   │   ├── convert/        # 实体转换器
│   │   └── model/          # 业务模型
│   ├── mapper/             # MyBatis Mapper
│   └── config/             # 配置类
```

---

## 7. 数据模型

### 7.1 核心表结构

```
┌─────────────────┐       ┌─────────────────┐
│ identity_       │       │ tenant_         │
│ identities      │       │ tenants         │
│ (全局身份)      │       │ (租户)          │
└────────┬────────┘       └────────┬────────┘
         │                         │
         │    ┌────────────────────┼────────────────────┐
         │    │                    │                    │
         ▼    ▼                    ▼                    ▼
┌─────────────────┐       ┌─────────────────┐  ┌─────────────────┐
│ identity_       │       │ tenant_         │  │ tenant_         │
│ memberships     │       │ spaces          │  │ configs         │
│ (成员关系)      │       │ (空间)          │  │ (租户配置)      │
└─────────────────┘       └─────────────────┘  └─────────────────┘
```

### 7.2 表前缀规范

| 前缀 | 模块 | 示例 |
|------|------|------|
| `identity_` | 身份相关 | `identity_identities`, `identity_credentials` |
| `tenant_` | 租户/空间相关 | `tenant_tenants`, `tenant_spaces`, `tenant_configs` |
| `sys_` | 系统相关 | `sys_dict_types`, `sys_dict_data` |
| `oauth2_` | OAuth2 相关 | `oauth2_clients` |

---

## 8. 扩展指南

### 8.1 何时将功能放入 Core？

**放入 Core 的条件**（必须全部满足）：

1. ✅ 是身份、租户、空间、成员关系的基础概念
2. ✅ 被多个其他模块依赖
3. ✅ 不包含具体业务逻辑（认证、授权、审计等）
4. ✅ 变更频率低，接口稳定

### 8.2 何时不放入 Core？

**不放入 Core 的情况**：

1. ❌ 只被单一模块使用 → 放入对应模块
2. ❌ 包含认证/授权逻辑 → `uiam-authn` / `uiam-authz`
3. ❌ 包含外部集成逻辑 → `uiam-connector`
4. ❌ 包含组织架构逻辑 → `uiam-dept`
5. ❌ 包含审计日志逻辑 → `uiam-audit`

### 8.3 新增核心实体流程

1. 在 `uiam-core-biz/domain/entity/` 创建实体类
2. 在 `uiam-core-api/service/` 定义服务接口
3. 在 `uiam-core-biz/service/impl/` 实现服务
4. 创建对应的 Mapper、Controller
5. 更新本文档的实体清单

---

## 9. 版本历史

| 版本 | 日期 | 变更说明 |
|------|------|----------|
| 1.0.0 | 2026-03-30 | 初始版本，定义 Core 模块边界 |

---

## 10. 参考资料

- [UIAM 架构设计文档](../README.md)
- [CLAUDE.md - 项目开发指南](../../CLAUDE.md)
- [AGENTS.md - AI Agent 指南](../../AGENTS.md)
