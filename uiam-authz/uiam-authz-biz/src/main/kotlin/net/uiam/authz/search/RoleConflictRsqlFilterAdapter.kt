package net.uiam.authz.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.AuthzRoleConflicts
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/role-conflicts 列表的 RSQL filter 适配器（统一查询标准，RBAC2 SoD）。
 *
 * selector 一律 snake_case 对齐 authz_role_conflicts 真实列；`tenant_id` 故意
 * 不在白名单——租户基线（含 tenant_id=0 全局哨兵，表注册
 * TENANT_WITH_GLOBAL_SENTINEL）由仓储层强制追加。
 * 默认排序保留端点现状 `id desc`（决定性分页）。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
object RoleConflictRsqlFilterAdapter {

    private val t = AuthzRoleConflicts.AUTHZ_ROLE_CONFLICTS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "role_a_id" to RsqlFieldSpec.long(t.ROLE_A_ID),
        "role_b_id" to RsqlFieldSpec.long(t.ROLE_B_ID),
        "conflict_type" to RsqlFieldSpec.text(t.CONFLICT_TYPE, RsqlOperator.CLOSED_OPS),
        "description" to RsqlFieldSpec.text(t.DESCRIPTION),
        "enabled" to RsqlFieldSpec.bool(t.ENABLED),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT),
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "conflict_type" to t.CONFLICT_TYPE,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "id" to t.ID,
    )

    /** 默认排序（端点现状）：id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.ID.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 约束文本字段的关键词 contains（description 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.DESCRIPTION)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`conflict_type,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
