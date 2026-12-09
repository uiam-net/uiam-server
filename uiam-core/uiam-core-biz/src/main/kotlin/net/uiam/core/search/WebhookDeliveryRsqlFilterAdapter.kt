package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.NotifyWebhookDeliveries
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1/webhooks/{id}/deliveries + /admv1 同名的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 DB 列名；路径参数 webhook id 是基线（repository 恒带
 * `webhook_id = ?` + 租户谓词），不是 selector；`tenant_id` 同样永不进白名单。
 * `status` 是封闭字符串域（success/failed/pending），值域不校验是既定取舍
 * （CLOSED_OPS 只限制算子）。默认排序保留该端点现状：`created_at desc`。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object WebhookDeliveryRsqlFilterAdapter {

    private val t = NotifyWebhookDeliveries.NOTIFY_WEBHOOK_DELIVERIES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "status" to RsqlFieldSpec.text(t.STATUS, RsqlOperator.CLOSED_OPS),
        "event" to RsqlFieldSpec.text(t.EVENT),
        "event_id" to RsqlFieldSpec.text(t.EVENT_ID),
        "http_status" to RsqlFieldSpec.int(t.HTTP_STATUS),
        "attempt" to RsqlFieldSpec.int(t.ATTEMPT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "next_retry_at" to RsqlFieldSpec.dateTime(t.NEXT_RETRY_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "created_at" to t.CREATED_AT,
        "next_retry_at" to t.NEXT_RETRY_AT,
        "attempt" to t.ATTEMPT,
        "status" to t.STATUS,
        "event" to t.EVENT,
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

    /** q → 事件类型/事件ID的关键词 contains（event/event_id 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.EVENT, t.EVENT_ID)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`created_at,-attempt`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
