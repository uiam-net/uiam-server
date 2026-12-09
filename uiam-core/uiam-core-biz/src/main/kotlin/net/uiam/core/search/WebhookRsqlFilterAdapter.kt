package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.NotifyWebhooks
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1/webhooks + /admv1/webhooks 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 DB 列名；`tenant_id` / `space_id` 故意不在白名单——
 * 作用域基线（tenant + space + 软删）由仓储层强制追加（见 WebhookRepository
 * .pageWebhooksByFilter），不由查询语言表达。`events` 是 JSON 数组字符串（CLOB），
 * 不做等值白名单（LIKE 粗匹配留给 events 列的未来 JSON 能力，不在本标准子集内）。
 * 默认排序保留该端点现状：`updated_at desc`。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object WebhookRsqlFilterAdapter {

    private val t = NotifyWebhooks.NOTIFY_WEBHOOKS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "status" to RsqlFieldSpec.int(t.STATUS),
        "name" to RsqlFieldSpec.text(t.NAME),
        "url" to RsqlFieldSpec.text(t.URL),
        "content_type" to RsqlFieldSpec.text(t.CONTENT_TYPE, RsqlOperator.CLOSED_OPS),
        "last_triggered_at" to RsqlFieldSpec.dateTime(t.LAST_TRIGGERED_AT),
        "last_success_at" to RsqlFieldSpec.dateTime(t.LAST_SUCCESS_AT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "name" to t.NAME,
        "status" to t.STATUS,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "last_triggered_at" to t.LAST_TRIGGERED_AT,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：updated_at desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.UPDATED_AT.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 订阅名称/回调地址的关键词 contains（name/url 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.NAME, t.URL)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`updated_at,-name`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
