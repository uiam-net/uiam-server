package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.NotifyAnnouncements
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/announcements 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 DB 列名；`tenant_id` / `space_id` 故意不在白名单——
 * 作用域基线（tenant + space + 软删）由仓储层强制追加（见 controller 的 adminScope 与
 * AnnouncementRepository.pageXxxByFilter），不由查询语言表达。
 * 默认排序保留该端点现状：`pinned desc, publish_at desc`（置顶优先，再按发布时间倒序）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object AnnouncementRsqlFilterAdapter {

    private val t = NotifyAnnouncements.NOTIFY_ANNOUNCEMENTS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "status" to RsqlFieldSpec.int(t.STATUS),
        "category" to RsqlFieldSpec.text(t.CATEGORY, RsqlOperator.CLOSED_OPS),
        "level" to RsqlFieldSpec.text(t.LEVEL, RsqlOperator.CLOSED_OPS),
        "target_type" to RsqlFieldSpec.text(t.TARGET_TYPE, RsqlOperator.CLOSED_OPS),
        "pinned" to RsqlFieldSpec.int(t.PINNED),
        "title" to RsqlFieldSpec.text(t.TITLE),
        "publish_at" to RsqlFieldSpec.dateTime(t.PUBLISH_AT),
        "expire_at" to RsqlFieldSpec.dateTime(t.EXPIRE_AT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "pinned" to t.PINNED,
        "publish_at" to t.PUBLISH_AT,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "title" to t.TITLE,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：pinned desc, publish_at desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.PINNED.desc(), t.PUBLISH_AT.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 标题/摘要的关键词 contains（title/summary 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.TITLE, t.SUMMARY)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`publish_at,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
