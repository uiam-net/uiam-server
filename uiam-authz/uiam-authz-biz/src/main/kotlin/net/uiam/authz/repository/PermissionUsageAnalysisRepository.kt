package net.uiam.authz.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Field
import org.jooq.Record
import org.jooq.SortField
import org.jooq.Table
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum
import net.uiam.db.tables.AuthzApiUsage
import net.uiam.db.tables.AuthzPermissions
import net.uiam.db.tables.AuthzRolePermissions
import net.uiam.db.tables.AuthzRoles
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime

/**
 * 权限使用分析 Repository（permission-usage-analysis S5）。
 *
 * S2 使用事实（authz_api_usage）× S4 端点绑定（authz_permissions.path/method）的读时 join：
 * 聚合全部收进派生表（usage_agg / role_agg），外层无 GROUP BY，分页 count = 权限行数。
 * 仅取绑定行（path 非空）——绑定口径即 S4 契约（api/button 绑、menu 不绑）。
 * 租户边界：所有子查询显式 tenant_id 谓词（与 S2/S4 同款，作用域监听器为第二道保险）。
 *
 * active_member_count 用聚合 FILTER 子句表达（count distinct(x) filter (where ...)）；
 * PostgreSQL 原生支持，jOOQ 对 MySQL 仿真为 CASE 计数，双库可移植。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
@Repository
open class PermissionUsageAnalysisRepository(
    private val dsl: DSLContext
) {

    private val p = AuthzPermissions.AUTHZ_PERMISSIONS
    private val u = AuthzApiUsage.AUTHZ_API_USAGE
    private val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS
    private val r = AuthzRoles.AUTHZ_ROLES

    /** 分析行原始聚合值；usage_status 由服务层按窗口判定（口径见枚举） */
    data class AnalysisRow(
        val permissionUuid: String,
        val code: String,
        val name: String?,
        val type: String?,
        val category: String?,
        val method: String,
        val path: String,
        val roleCount: Int,
        val totalUseCount: Long,
        val memberCount: Int,
        val activeMemberCount: Int,
        val lastUsedAt: LocalDateTime?,
    )

    /** 使用聚合派生表：(method, path) × 全历史总量/去重成员/窗口活跃成员/最近使用 */
    private fun usageAggTable(tenantId: Long, since: LocalDateTime): Table<*> =
        dsl.select(
            u.METHOD.`as`("agg_method"),
            u.PATH.`as`("agg_path"),
            DSL.sum(u.USE_COUNT).cast(Long::class.java).`as`("total_use_count"),
            DSL.countDistinct(u.MEMBERSHIP_ID).`as`("member_count"),
            DSL.countDistinct(u.MEMBERSHIP_ID).filterWhere(u.LAST_USED_AT.ge(since)).`as`("active_member_count"),
            DSL.max(u.LAST_USED_AT).`as`("last_used_at"),
        )
            .from(u)
            .where(u.TENANT_ID.eq(tenantId))
            .groupBy(u.METHOD, u.PATH)
            .asTable("usage_agg")

    /** 角色计数派生表：授予权限的未删且启用角色数（僵尸优先级参考） */
    private fun roleAggTable(tenantId: Long): Table<*> =
        dsl.select(
            rp.PERMISSION_ID.`as`("agg_permission_id"),
            DSL.count().`as`("role_count"),
        )
            .from(rp)
            .join(r).on(r.ID.eq(rp.ROLE_ID))
            .where(rp.TENANT_ID.eq(tenantId))
            .and(rp.DELETED_AT.isNull)
            .and(r.DELETED_AT.isNull)
            .and(r.STATUS.eq(1.toShort()))
            .groupBy(rp.PERMISSION_ID)
            .asTable("role_agg")

    /** 派生表字段按名取非空引用（名字写错即刻失败，而非静默生成错列） */
    private fun <T> derived(table: Table<*>, name: String, type: Class<T>): Field<T> =
        table.field(name, type) ?: error("派生表 ${table.name} 缺少字段 $name")

    private fun baseCondition(tenantId: Long): Condition =
        p.TENANT_ID.eq(tenantId)
            .and(p.DELETED_AT.isNull)
            .and(p.PATH.isNotNull)

    /**
     * 状态筛选下推到 SQL（分页正确性要求）：条件与枚举口径一一对应，
     * DORMANT/ACTIVE 依赖 LEFT JOIN 后的 last_used_at（NULL 比较为假，天然排除 NEVER_USED）。
     */
    private fun statusCondition(
        status: PermissionUsageStatusEnum?,
        since: LocalDateTime,
        totalUseCount: Field<Long>,
        lastUsedAt: Field<LocalDateTime>,
    ): Condition? = when (status) {
        null -> null
        PermissionUsageStatusEnum.NEVER_USED -> totalUseCount.isNull()
        PermissionUsageStatusEnum.DORMANT -> lastUsedAt.lt(since)
        PermissionUsageStatusEnum.ACTIVE -> lastUsedAt.ge(since)
    }

    /** 僵尸优先：从未使用排最前（NULLS FIRST，jOOQ 对 MySQL 仿真），id 兜底稳定分页 */
    private fun defaultSort(lastUsedAt: Field<LocalDateTime>): List<SortField<*>> = listOf(
        lastUsedAt.asc().nullsFirst(),
        p.ID.asc(),
    )

    private fun mapAnalysis(record: Record): AnalysisRow = AnalysisRow(
        permissionUuid = record.get("permission_uuid", String::class.java) ?: "",
        code = record.get("code", String::class.java) ?: "",
        name = record.get("name", String::class.java),
        type = record.get("type", String::class.java),
        category = record.get("category", String::class.java),
        method = record.get("method", String::class.java) ?: "",
        path = record.get("path", String::class.java) ?: "",
        roleCount = record.get("role_count", Int::class.java) ?: 0,
        totalUseCount = record.get("total_use_count", Long::class.java) ?: 0L,
        memberCount = record.get("member_count", Int::class.java) ?: 0,
        activeMemberCount = record.get("active_member_count", Int::class.java) ?: 0,
        lastUsedAt = record.get("last_used_at", LocalDateTime::class.java),
    )

    /** 分页查询权限使用分析（当前租户的绑定权限 × 聚合使用事实） */
    open fun pagePermissionUsageAnalysis(
        tenantId: Long,
        since: LocalDateTime,
        statusFilter: PermissionUsageStatusEnum?,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<AnalysisRow> {
        val usageAgg = usageAggTable(tenantId, since)
        val roleAgg = roleAggTable(tenantId)
        val aggMethod = derived(usageAgg, "agg_method", String::class.java)
        val aggPath = derived(usageAgg, "agg_path", String::class.java)
        val aggPermissionId = derived(roleAgg, "agg_permission_id", Long::class.java)
        val roleCount = derived(roleAgg, "role_count", Int::class.java)
        val totalUseCount = derived(usageAgg, "total_use_count", Long::class.java)
        val memberCount = derived(usageAgg, "member_count", Int::class.java)
        val activeMemberCount = derived(usageAgg, "active_member_count", Int::class.java)
        val lastUsedAt = derived(usageAgg, "last_used_at", LocalDateTime::class.java)

        val select = dsl.select(
            p.UUID.`as`("permission_uuid"),
            p.CODE.`as`("code"),
            p.NAME.`as`("name"),
            p.TYPE.`as`("type"),
            p.CATEGORY.`as`("category"),
            p.METHOD.`as`("method"),
            p.PATH.`as`("path"),
            roleCount.coalesce(DSL.inline(0)).`as`("role_count"),
            totalUseCount.coalesce(DSL.inline(0L)).`as`("total_use_count"),
            memberCount.coalesce(DSL.inline(0)).`as`("member_count"),
            activeMemberCount.coalesce(DSL.inline(0)).`as`("active_member_count"),
            lastUsedAt.`as`("last_used_at"),
        )
            .from(p)
            .leftJoin(usageAgg).on(aggMethod.eq(p.METHOD).and(aggPath.eq(p.PATH)))
            .leftJoin(roleAgg).on(aggPermissionId.eq(p.ID))

        var condition = baseCondition(tenantId)
        statusCondition(statusFilter, since, totalUseCount, lastUsedAt)?.let { condition = condition.and(it) }

        val filtered = select.where(condition)
        val total = dsl.fetchCount(filtered).toLong()
        if (pageSize <= 0L) {
            return PageResult.of(emptyList(), total, pageNum, pageSize)
        }
        val rows = filtered
            .orderBy(defaultSort(lastUsedAt))
            .limit(pageSize)
            .offset((pageNum - 1).coerceAtLeast(0) * pageSize)
            .fetch(::mapAnalysis)
        return PageResult.of(rows, total, pageNum, pageSize)
    }

    /** 全量分析行（汇总统计用；规模 = 租户绑定权限数，量级安全） */
    open fun listPermissionUsageAnalysis(
        tenantId: Long,
        since: LocalDateTime,
    ): List<AnalysisRow> {
        val usageAgg = usageAggTable(tenantId, since)
        val roleAgg = roleAggTable(tenantId)
        val aggMethod = derived(usageAgg, "agg_method", String::class.java)
        val aggPath = derived(usageAgg, "agg_path", String::class.java)
        val aggPermissionId = derived(roleAgg, "agg_permission_id", Long::class.java)
        val roleCount = derived(roleAgg, "role_count", Int::class.java)
        val totalUseCount = derived(usageAgg, "total_use_count", Long::class.java)
        val memberCount = derived(usageAgg, "member_count", Int::class.java)
        val activeMemberCount = derived(usageAgg, "active_member_count", Int::class.java)
        val lastUsedAt = derived(usageAgg, "last_used_at", LocalDateTime::class.java)

        return dsl.select(
            p.UUID.`as`("permission_uuid"),
            p.CODE.`as`("code"),
            p.NAME.`as`("name"),
            p.TYPE.`as`("type"),
            p.CATEGORY.`as`("category"),
            p.METHOD.`as`("method"),
            p.PATH.`as`("path"),
            roleCount.coalesce(DSL.inline(0)).`as`("role_count"),
            totalUseCount.coalesce(DSL.inline(0L)).`as`("total_use_count"),
            memberCount.coalesce(DSL.inline(0)).`as`("member_count"),
            activeMemberCount.coalesce(DSL.inline(0)).`as`("active_member_count"),
            lastUsedAt.`as`("last_used_at"),
        )
            .from(p)
            .leftJoin(usageAgg).on(aggMethod.eq(p.METHOD).and(aggPath.eq(p.PATH)))
            .leftJoin(roleAgg).on(aggPermissionId.eq(p.ID))
            .where(baseCondition(tenantId))
            .orderBy(defaultSort(lastUsedAt))
            .fetch(::mapAnalysis)
    }

    /**
     * 未归因端点数：有使用流量但 method+path 不匹配任何（未删）绑定权限的组合数。
     * 绑定覆盖缺口的信号（S4 不绑清单 + 租户自定义绑定缺口都会体现）。
     */
    open fun countUnattributedEndpoints(tenantId: Long): Int {
        val boundExists = DSL.selectOne()
            .from(p)
            .where(p.TENANT_ID.eq(tenantId))
            .and(p.DELETED_AT.isNull)
            .and(p.METHOD.eq(u.METHOD))
            .and(p.PATH.eq(u.PATH))
        return dsl.select(DSL.count())
            .from(
                DSL.selectDistinct(u.METHOD, u.PATH)
                    .from(u)
                    .where(u.TENANT_ID.eq(tenantId))
                    .and(DSL.notExists(boundExists))
            )
            .fetchOne(0, Int::class.java) ?: 0
    }
}
