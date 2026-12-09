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
import net.uiam.db.tables.AuthzSubjectRoles
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime

/**
 * 角色挖掘 Repository（role-mining S6）。
 *
 * 角色 × 绑定权限 × 持有者使用的确定性矩阵：启用角色 INNER JOIN 角色权限与绑定权限
 * （path 非空 = S4 绑定口径），LEFT JOIN 两个聚合派生表——
 * holders_agg（role_id → USER 持有者数）与 usage_agg（(role_id, method, path) →
 * 持有者使用聚合，经 subject_roles.subject_id = api_usage.membership_id 连接）。
 * 归因口径：持有者使用（多角色成员计入每个角色，spec §2）。
 * 租户边界：全部子查询显式 tenant_id 谓词（作用域监听器为第二道保险）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
@Repository
open class RoleMiningRepository(
    private val dsl: DSLContext
) {

    private val r = AuthzRoles.AUTHZ_ROLES
    private val rp = AuthzRolePermissions.AUTHZ_ROLE_PERMISSIONS
    private val p = AuthzPermissions.AUTHZ_PERMISSIONS
    private val sr = AuthzSubjectRoles.AUTHZ_SUBJECT_ROLES
    private val u = AuthzApiUsage.AUTHZ_API_USAGE

    /** 主体类型字面量与 authz SubjectTypeEnum.USER 对齐（仓储层不引枚举，同 P17 先例） */
    private val subjectTypeUser = "USER"

    /** 矩阵行原始聚合值；usage_status 由服务层按窗口判定（口径同 S5） */
    data class MatrixRow(
        val roleUuid: String,
        val roleCode: String,
        val roleName: String?,
        val holderCount: Int,
        val permissionUuid: String,
        val permissionCode: String,
        val permissionName: String?,
        val method: String,
        val path: String,
        val totalUseCount: Long,
        val memberCount: Int,
        val activeMemberCount: Int,
        val lastUsedAt: LocalDateTime?,
    )

    /** 派生表字段按名取非空引用（名字写错即刻失败，而非静默生成错列） */
    private fun <T> derived(table: Table<*>, name: String, type: Class<T>): Field<T> =
        table.field(name, type) ?: error("派生表 ${table.name} 缺少字段 $name")

    /** 持有者计数派生表：role_id → 未删 USER 主体数 */
    private fun holdersAggTable(tenantId: Long): Table<*> =
        dsl.select(
            sr.ROLE_ID.`as`("agg_role_id"),
            DSL.count().`as`("holder_count"),
        )
            .from(sr)
            .where(sr.TENANT_ID.eq(tenantId))
            .and(sr.SUBJECT_TYPE.eq(subjectTypeUser))
            .and(sr.DELETED_AT.isNull)
            .groupBy(sr.ROLE_ID)
            .asTable("holders_agg")

    /**
     * 持有者使用派生表：(role_id, method, path) → 使用聚合。
     * 使用行按成员持有关系归入其每个角色（多角色重复计数为口径特性）。
     */
    private fun usageAggTable(tenantId: Long, since: LocalDateTime): Table<*> =
        dsl.select(
            sr.ROLE_ID.`as`("agg_role_id"),
            u.METHOD.`as`("agg_method"),
            u.PATH.`as`("agg_path"),
            DSL.sum(u.USE_COUNT).cast(Long::class.java).`as`("total_use_count"),
            DSL.countDistinct(u.MEMBERSHIP_ID).`as`("member_count"),
            DSL.countDistinct(u.MEMBERSHIP_ID).filterWhere(u.LAST_USED_AT.ge(since)).`as`("active_member_count"),
            DSL.max(u.LAST_USED_AT).`as`("last_used_at"),
        )
            .from(sr)
            .join(u).on(u.MEMBERSHIP_ID.eq(sr.SUBJECT_ID).and(u.TENANT_ID.eq(tenantId)))
            .where(sr.TENANT_ID.eq(tenantId))
            .and(sr.SUBJECT_TYPE.eq(subjectTypeUser))
            .and(sr.DELETED_AT.isNull)
            .groupBy(sr.ROLE_ID, u.METHOD, u.PATH)
            .asTable("usage_agg")

    private fun baseCondition(tenantId: Long): Condition =
        r.TENANT_ID.eq(tenantId)
            .and(r.DELETED_AT.isNull)
            .and(r.STATUS.eq(1.toShort()))
            .and(rp.TENANT_ID.eq(tenantId))
            .and(rp.DELETED_AT.isNull)
            .and(p.DELETED_AT.isNull)
            .and(p.PATH.isNotNull)

    /** 状态筛选下推（分页正确性）；口径与 S5 statusCondition 一致 */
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

    /** 角色分组可读 + 角色内僵尸优先 + 权限码稳定兜底 */
    private fun defaultSort(
        lastUsedAt: Field<LocalDateTime>,
        permissionCode: Field<String>,
    ): List<SortField<*>> = listOf(
        r.CODE.asc(),
        r.ID.asc(),
        lastUsedAt.asc().nullsFirst(),
        permissionCode.asc(),
    )

    private fun mapRow(record: Record): MatrixRow = MatrixRow(
        roleUuid = record.get("role_uuid", String::class.java) ?: "",
        roleCode = record.get("role_code", String::class.java) ?: "",
        roleName = record.get("role_name", String::class.java),
        holderCount = record.get("holder_count", Int::class.java) ?: 0,
        permissionUuid = record.get("permission_uuid", String::class.java) ?: "",
        permissionCode = record.get("permission_code", String::class.java) ?: "",
        permissionName = record.get("permission_name", String::class.java),
        method = record.get("method", String::class.java) ?: "",
        path = record.get("path", String::class.java) ?: "",
        totalUseCount = record.get("total_use_count", Long::class.java) ?: 0L,
        memberCount = record.get("member_count", Int::class.java) ?: 0,
        activeMemberCount = record.get("active_member_count", Int::class.java) ?: 0,
        lastUsedAt = record.get("last_used_at", LocalDateTime::class.java),
    )

    /** 矩阵查询部件（join 链泛型交给推断，与 S5 同款取舍；星投影规避 Record 型变冲突） */
    private class MatrixQuery(
        val select: org.jooq.SelectJoinStep<out Record>,
        val base: Condition,
        val totalUseCount: Field<Long>,
        val lastUsedAt: Field<LocalDateTime>,
    )

    /** 组装矩阵基查询（分页/全量共用；条件由调用方 where 组装） */
    private fun matrixQuery(
        tenantId: Long,
        since: LocalDateTime,
    ): MatrixQuery {
        val usageAgg = usageAggTable(tenantId, since)
        val holdersAgg = holdersAggTable(tenantId)
        val aggRole = derived(usageAgg, "agg_role_id", Long::class.java)
        val aggMethod = derived(usageAgg, "agg_method", String::class.java)
        val aggPath = derived(usageAgg, "agg_path", String::class.java)
        val totalUseCount = derived(usageAgg, "total_use_count", Long::class.java)
        val memberCount = derived(usageAgg, "member_count", Int::class.java)
        val activeMemberCount = derived(usageAgg, "active_member_count", Int::class.java)
        val lastUsedAt = derived(usageAgg, "last_used_at", LocalDateTime::class.java)
        val holdersRole = derived(holdersAgg, "agg_role_id", Long::class.java)
        val holderCount = derived(holdersAgg, "holder_count", Int::class.java)

        val select = dsl.select(
            r.UUID.`as`("role_uuid"),
            r.CODE.`as`("role_code"),
            r.NAME.`as`("role_name"),
            holderCount.coalesce(DSL.inline(0)).`as`("holder_count"),
            p.UUID.`as`("permission_uuid"),
            p.CODE.`as`("permission_code"),
            p.NAME.`as`("permission_name"),
            p.METHOD.`as`("method"),
            p.PATH.`as`("path"),
            totalUseCount.coalesce(DSL.inline(0L)).`as`("total_use_count"),
            memberCount.coalesce(DSL.inline(0)).`as`("member_count"),
            activeMemberCount.coalesce(DSL.inline(0)).`as`("active_member_count"),
            lastUsedAt.`as`("last_used_at"),
        )
            .from(r)
            .join(rp).on(rp.ROLE_ID.eq(r.ID))
            .join(p).on(p.ID.eq(rp.PERMISSION_ID))
            .leftJoin(usageAgg).on(aggRole.eq(r.ID).and(aggMethod.eq(p.METHOD)).and(aggPath.eq(p.PATH)))
            .leftJoin(holdersAgg).on(holdersRole.eq(r.ID))
        return MatrixQuery(select, baseCondition(tenantId), totalUseCount, lastUsedAt)
    }

    /** 分页查询角色权限使用矩阵 */
    open fun pagePermissionUsageMatrix(
        tenantId: Long,
        since: LocalDateTime,
        statusFilter: PermissionUsageStatusEnum?,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<MatrixRow> {
        val parts = matrixQuery(tenantId, since)
        var condition = parts.base
        statusCondition(statusFilter, since, parts.totalUseCount, parts.lastUsedAt)?.let { condition = condition.and(it) }

        val filtered = parts.select.where(condition)
        val total = dsl.fetchCount(filtered).toLong()
        if (pageSize <= 0L) {
            return PageResult.of(emptyList(), total, pageNum, pageSize)
        }
        val rows = filtered
            .orderBy(defaultSort(parts.lastUsedAt, p.CODE))
            .limit(pageSize)
            .offset((pageNum - 1).coerceAtLeast(0) * pageSize)
            .fetch(::mapRow)
        return PageResult.of(rows, total, pageNum, pageSize)
    }

    /** 全量矩阵行（LLM 分析用；服务层截断到 MAX_ROWS） */
    open fun listPermissionUsageMatrix(
        tenantId: Long,
        since: LocalDateTime,
    ): List<MatrixRow> {
        val parts = matrixQuery(tenantId, since)
        return parts.select
            .where(parts.base)
            .orderBy(defaultSort(parts.lastUsedAt, p.CODE))
            .fetch(::mapRow)
    }
}
