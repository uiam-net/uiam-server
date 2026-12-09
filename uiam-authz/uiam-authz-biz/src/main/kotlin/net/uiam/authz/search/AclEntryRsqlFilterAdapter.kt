package net.uiam.authz.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.AuthzAclEntries
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/acl-entries 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 authz_acl_entries 真实列；`tenant_id` /
 * `space_id` 故意不在白名单——租户基线（表注册 TENANT_AND_SPACE）与作用域
 * （租户全局 OR 绑定空间）由仓储层强制追加。
 * 默认排序保留端点现状 `id desc`（决定性分页）。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
object AclEntryRsqlFilterAdapter {

    private val t = AuthzAclEntries.AUTHZ_ACL_ENTRIES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "resource_type" to RsqlFieldSpec.text(t.RESOURCE_TYPE),
        "resource_uuid" to RsqlFieldSpec.text(t.RESOURCE_UUID),
        "subject_type" to RsqlFieldSpec.text(t.SUBJECT_TYPE, RsqlOperator.CLOSED_OPS),
        "subject_id" to RsqlFieldSpec.long(t.SUBJECT_ID),
        "action" to RsqlFieldSpec.text(t.ACTION),
        "effect" to RsqlFieldSpec.text(t.EFFECT, RsqlOperator.CLOSED_OPS),
        "expires_at" to RsqlFieldSpec.dateTime(t.EXPIRES_AT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT),
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "resource_type" to t.RESOURCE_TYPE,
        "action" to t.ACTION,
        "effect" to t.EFFECT,
        "expires_at" to t.EXPIRES_AT,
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

    /** q → 条目文本字段的关键词 contains（action/resource_type 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.ACTION, t.RESOURCE_TYPE)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`action,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
