package net.uiam.core.tenant

/**
 * 租户隔离作用域分类
 *
 * 描述一张表在多租户隔离体系中的角色，供 [TenantScopedTables] 注册表和
 * jOOQ [net.uiam.server.config.tenant.TenantScopeVisitListener] 使用。
 *
 * 分类依据：Liquibase changelog 中 `tenant_id` / `space_id` 列的存在性、类型、
 * 是否可空、以及是否使用 `tenant_id = 0` 作为全局元数据哨兵值。
 *
 * @see TenantScopedTables
 * @author UIAM Team
 * @since 1.0.0
 */
enum class TableScope {

    /**
     * 纯租户隔离表：仅 `tenant_id BIGINT NOT NULL`，无 `space_id`。
     *
     * 查询必须带 `tenant_id = ?` 谓词，否则视为违规。
     *
     * 例：`tenant_configs`、`org_organizations`、`authn_applications`、`authz_roles`。
     */
    TENANT_SCOPED,

    /**
     * 租户 + 空间双维度表：`tenant_id BIGINT NOT NULL` 且 `space_id BIGINT NOT NULL`
     * （通常 `DEFAULT 0`，0 表示租户级）。
     *
     * 查询必须带 `tenant_id = ?`；`space_id` 谓词视请求上下文决定。
     *
     * 例：`identity_memberships`、`tenant_spaces`、`sys_configs`、`notify_*`。
     */
    TENANT_AND_SPACE,

    /**
     * 带全局哨兵的租户表：`tenant_id BIGINT NOT NULL`，但 `tenant_id = 0` 行是
     * 系统级共享元数据（权限目录、菜单模板、角色模板等）。
     *
     * 查询谓词应为 `tenant_id = ? OR tenant_id = 0`，否则租户将看不到自己的角色/权限。
     *
     * 例：`authz_permissions`、`authz_menus`、`authz_roles`。
     */
    TENANT_WITH_GLOBAL_SENTINEL,

    /**
     * `tenant_id` 可空的特殊表。
     *
     * 包括：(a) 认证前写入的表（`security_login_attempts` 等在租户解析前产生）；
     * (b) 跨租户共享表（`identity_identities` 恒为 0、`identity_credentials` 有 scope_type 判别）。
     *
     * 这类表**不强制** tenant 谓词，由应用层显式处理。
     */
    TENANT_NULLABLE_EXCEPTION,

    /**
     * 全局表：完全没有 `tenant_id` 列（或使用 `tenant_code VARCHAR` 等非标准列）。
     *
     * 完全豁免租户过滤校验。
     *
     * 例：`tenant_tenants`、`authn_oauth2_authorizations`、`authn_app_keys`、
     * `connector_social_bindings`、`sys_logs`、`DATABASECHANGELOG`。
     */
    GLOBAL_UNSCOPED;

    /**
     * 是否需要 `tenant_id` 谓词（前三类），即 VisitListener 校验的目标集合。
     */
    fun requiresTenantIdPredicate(): Boolean = when (this) {
        TENANT_SCOPED,
        TENANT_AND_SPACE,
        TENANT_WITH_GLOBAL_SENTINEL -> true
        TENANT_NULLABLE_EXCEPTION,
        GLOBAL_UNSCOPED -> false
    }

    /**
     * 是否包含 `tenant_id = 0` 全局哨兵行（影响谓词形状：需要 `OR tenant_id = 0`）。
     */
    fun hasGlobalSentinel(): Boolean = this == TENANT_WITH_GLOBAL_SENTINEL
}
