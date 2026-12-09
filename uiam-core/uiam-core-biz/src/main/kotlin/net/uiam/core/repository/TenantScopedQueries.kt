@file:JvmName("TenantScopedQueries")

package net.uiam.core.repository

import org.jooq.Condition
import org.jooq.Field
import org.jooq.Record
import org.jooq.Table
import net.uiam.core.context.RequestContext
import net.uiam.core.tenant.TenantScopedTables

/**
 * 租户隔离查询扩展函数（P0 多租户中心化过滤方案 S3）。
 *
 * 让"正确写法"变成一行调用，避免每个 repository 方法都手写
 * `.and(t.TENANT_ID.eq(RequestContext.requireTenantId()))` 然后漏写。
 *
 * ## 用法
 *
 * ```kotlin
 * // before (违规风险高):
 * dsl.select(*allFields).from(t).where(t.ID.eq(id)).fetchOne(::map)
 *
 * // after (租户谓词自动追加):
 * dsl.select(*allFields).from(t)
 *     .where(t.ID.eq(id).andTenantScoped(t))
 *     .fetchOne(::map)
 *
 * // 或对 by-id 查询用一站式包装:
 * dsl.select(*allFields).from(t)
 *     .where(t.ID.eq(id).andTenantIdIfScoped(t))
 *     .fetchOne(::map)
 * ```
 *
 * ## 语义
 *
 * - 表属于租户隔离范畴（[TenantScopedTables.requiresTenantId]）：
 *   追加 `t.TENANT_ID = <currentTenantId>`；若表带全局哨兵，再加 `OR t.TENANT_ID = 0`
 * - 表不属于租户隔离范畴（GLOBAL_UNSCOPED / TENANT_NULLABLE_EXCEPTION）：
 *   返回原 condition 不追加（避免破坏 identity_identities 等豁免表）
 * - RequestContext 无 tenant（bootstrap / system / bypass）：返回原 condition
 *   —— 最后一道防线由 TenantScopeVisitListener 兜底
 *
 * @author UIAM Team
 * @since 1.0.0
 */

/**
 * 对当前 condition 追加 `t.TENANT_ID = currentTenantId()`（必要时含 `OR tenant_id = 0`）。
 *
 * 若 [table] 不是租户隔离表，或 RequestContext 无 tenant，原样返回。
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
 *
 * 与 [andTenantIdIfScoped] 配套用于双维度表。若无需 space 隔离或无 space 上下文，原样返回。
 */
fun Condition.andSpaceIdIfScoped(table: Table<*>): Condition {
    if (!TenantScopedTables.requiresTenantId(table.name)) return this
    val spaceId = RequestContext.getSpaceId() ?: return this
    val spaceField = table.spaceIdFieldTyped() ?: return this
    return this.and(spaceField.eq(spaceId))
}

/**
 * 同时追加 tenant 和 space 谓词（space 仅在 context 有时追加）。
 *
 * 等价于 `cond.andTenantIdIfScoped(t).andSpaceIdIfScoped(t)`。
 */
fun Condition.andTenantScoped(table: Table<*>): Condition =
    this.andTenantIdIfScoped(table).andSpaceIdIfScoped(table)

/**
 * 构造"按 id 查询 + 租户谓词"的条件。
 *
 * 适用于 repository 的 `findById` / `findByUuid` 类方法。例如：
 * ```kotlin
 * dsl.select(*allFields).from(t)
 *     .where(tenantScopedById(t, t.ID, id))
 *     .fetchOne(::map)
 * ```
 */
fun tenantScopedById(table: Table<*>, idField: Field<Long>, id: Long): Condition =
    idField.eq(id).andTenantIdIfScoped(table)

/**
 * 构造"按 id 列表查询 + 租户谓词"的条件。
 */
fun tenantScopedByIds(table: Table<*>, idField: Field<Long>, ids: Collection<Long>): Condition =
    idField.`in`(ids).andTenantIdIfScoped(table)

// ========== 内部工具 ==========

/**
 * 强类型化的 tenant_id 字段访问；列不存在或非 Long 类型则返回 null。
 */
@Suppress("UNCHECKED_CAST")
internal fun Table<*>.tenantIdFieldTyped(): Field<Long>? =
    runCatching { field("TENANT_ID") as? Field<Long> }.getOrNull()

/**
 * 强类型化的 space_id 字段访问；列不存在或非 Long 类型则返回 null。
 */
@Suppress("UNCHECKED_CAST")
internal fun Table<*>.spaceIdFieldTyped(): Field<Long>? =
    runCatching { field("SPACE_ID") as? Field<Long> }.getOrNull()
