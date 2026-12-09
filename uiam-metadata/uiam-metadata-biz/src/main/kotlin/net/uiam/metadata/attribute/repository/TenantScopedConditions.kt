@file:JvmName("TenantScopedConditions")

package net.uiam.metadata.attribute.repository

import org.jooq.Condition
import org.jooq.Field
import org.jooq.Table
import net.uiam.core.context.RequestContext
import net.uiam.core.tenant.TenantScopedTables

/**
 * metadata 域租户隔离查询扩展（语义与 core-biz 的 TenantScopedQueries 一致）。
 *
 * 复制而非复用的原因：依赖方向为 core-biz → metadata-biz，metadata-biz 不能反向
 * 引用 core-biz 的扩展函数；本文件仅依赖 core-api（TenantScopedTables / RequestContext）
 * 与 jOOQ。语义漂移以 core 侧为准，两处需同步维护。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */

/**
 * 对当前 condition 追加 `t.TENANT_ID = currentTenantId()`（必要时含 `OR tenant_id = 0`）。
 */
fun Condition.andTenantIdIfScoped(table: Table<*>): Condition {
    if (!TenantScopedTables.requiresTenantId(table.name)) return this
    val tenantId = RequestContext.getTenantId() ?: return this
    val tenantField = table.tenantIdFieldTyped() ?: return this
    return if (TenantScopedTables.hasGlobalSentinel(table.name)) {
        this.and(tenantField.eq(tenantId).or(tenantField.eq(0L)))
    } else {
        this.and(tenantField.eq(tenantId))
    }
}

/**
 * 对当前 condition 追加 `t.SPACE_ID = currentSpaceId()`（仅在 RequestContext 有 space 时）。
 */
fun Condition.andSpaceIdIfScoped(table: Table<*>): Condition {
    if (!TenantScopedTables.requiresTenantId(table.name)) return this
    val spaceId = RequestContext.getSpaceId() ?: return this
    val spaceField = table.spaceIdFieldTyped() ?: return this
    return this.and(spaceField.eq(spaceId))
}

/**
 * 同时追加 tenant 和 space 谓词（space 仅在 context 有时追加）。
 */
fun Condition.andTenantScoped(table: Table<*>): Condition =
    this.andTenantIdIfScoped(table).andSpaceIdIfScoped(table)

@Suppress("UNCHECKED_CAST")
private fun Table<*>.tenantIdFieldTyped(): Field<Long>? =
    runCatching { field("TENANT_ID") as? Field<Long> }.getOrNull()

@Suppress("UNCHECKED_CAST")
private fun Table<*>.spaceIdFieldTyped(): Field<Long>? =
    runCatching { field("SPACE_ID") as? Field<Long> }.getOrNull()
