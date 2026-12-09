package net.uiam.authz.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.AuthzPermissions
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/spaces/permissions 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 authz_permissions 真实列；`tenant_id` / `space_id`
 * 故意不在白名单——空间上下文来自会话（RequestContext），基线谓词
 * （tenant + space + 软删）由仓储层强制追加（见 PermissionRepository.pagePermissionsBySpaceFilter）。
 *
 * 默认排序保留端点现状 `sort_order asc, created_at desc`。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object PermissionRsqlFilterAdapter {

    private val t = AuthzPermissions.AUTHZ_PERMISSIONS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "code" to RsqlFieldSpec.text(t.CODE),
        "name" to RsqlFieldSpec.text(t.NAME),
        "description" to RsqlFieldSpec.text(t.DESCRIPTION),
        "type" to RsqlFieldSpec.text(t.TYPE, RsqlOperator.CLOSED_OPS),
        "category" to RsqlFieldSpec.text(t.CATEGORY, RsqlOperator.CLOSED_OPS),
        "status" to RsqlFieldSpec.short(t.STATUS),
        "is_system" to RsqlFieldSpec.bool(t.IS_SYSTEM),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "sort_order" to t.SORT_ORDER,
        "code" to t.CODE,
        "name" to t.NAME,
        "type" to t.TYPE,
        "status" to t.STATUS,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：sort_order asc, created_at desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.SORT_ORDER.asc(), t.CREATED_AT.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 权限文本字段的关键词 contains（code/name 的 OR，对齐 legacy keyword 语义）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.CODE, t.NAME)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`sort_order,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
