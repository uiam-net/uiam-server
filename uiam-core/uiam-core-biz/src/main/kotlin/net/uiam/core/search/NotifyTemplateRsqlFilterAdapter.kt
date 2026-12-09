package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.NotifyTemplates
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1/notify-templates 与 /admv1/notify-templates 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 DB 列名；`tenant_id` / `space_id` 故意不在白名单——
 * 作用域基线（service currentScope 解析出的 tenant + space + 软删）由仓储层强制追加。
 * `content`（正文模板）不开放查询。默认排序保留该端点现状：`updated_at desc`。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object NotifyTemplateRsqlFilterAdapter {

    private val t = NotifyTemplates.NOTIFY_TEMPLATES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "code" to RsqlFieldSpec.text(t.CODE),
        "name" to RsqlFieldSpec.text(t.NAME),
        "channel" to RsqlFieldSpec.text(t.CHANNEL, RsqlOperator.CLOSED_OPS),
        "locale" to RsqlFieldSpec.text(t.LOCALE, RsqlOperator.CLOSED_OPS),
        "status" to RsqlFieldSpec.int(t.STATUS),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "code" to t.CODE,
        "name" to t.NAME,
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

    /** q → 模板编码/名称的关键词 contains（code/name 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.CODE, t.NAME)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`code,-updated_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
