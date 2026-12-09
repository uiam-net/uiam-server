package net.uiam.dept.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.IdentityGroups
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /v1/user-groups 列表的 RSQL filter 适配器（统一查询标准，照 core 命名）。
 *
 * selector 一律 snake_case 对齐 DB 列名；`tenant_id` / `space_id`（含 `spaceId`）
 * 故意不在白名单——空间作用域经 legacy `space_id` 请求参数解析为基线谓词
 * （见 UserGroupRepository.pageGroupsByFilter），不由查询语言表达。
 * `type`（static/dynamic）为封闭值域，值域不校验是既定取舍。
 * 默认排序保留该端点现状：`created_at desc`。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object UserGroupRsqlFilterAdapter {

    private val t = IdentityGroups.IDENTITY_GROUPS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "name" to RsqlFieldSpec.text(t.NAME),
        "code" to RsqlFieldSpec.text(t.CODE),
        "type" to RsqlFieldSpec.text(t.TYPE, RsqlOperator.CLOSED_OPS),
        "status" to RsqlFieldSpec.int(t.STATUS),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "name" to t.NAME,
        "code" to t.CODE,
        "type" to t.TYPE,
        "status" to t.STATUS,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：created_at desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 用户组名称/代码的关键词 contains（name/code 的 OR，与既有 listGroups 行为一致）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.NAME, t.CODE)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`created_at,-name`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
