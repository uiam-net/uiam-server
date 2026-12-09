package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.IdentityUserFilters
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/user-filters 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 DB 列名；`tenant_id` / `space_id` / `owner_user_id`
 * 故意不在白名单——owner 隔离是本资源的核心安全契约，基线谓词
 * （tenant + space + owner + 软删）由仓储层强制追加（见 UserFilterRepository
 * .pageByOwnerFilter），不由查询语言表达。表无「类型」列，白名单即 name + 时间列。
 * 默认排序保留该端点现状：`created_at desc`（最新保存在前）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object UserFilterRsqlFilterAdapter {

    private val t = IdentityUserFilters.IDENTITY_USER_FILTERS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "name" to RsqlFieldSpec.text(t.NAME),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "name" to t.NAME,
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

    /** q → 筛选名称的关键词 contains（name 单字段）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.NAME)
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
