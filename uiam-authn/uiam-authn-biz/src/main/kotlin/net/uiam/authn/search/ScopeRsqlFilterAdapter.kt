package net.uiam.authn.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.UiamScopes
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/scopes 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 uiam_scopes 真实列；`tenant_id` 故意不在白名单——
 * 可见性基线（当前租户 + 平台预置 tenant_id=0）由仓储层强制追加（见 ScopeRepository.pageByFilter）。
 *
 * `status` 为 smallint（1=ENABLED / 0=DISABLED），与迁移前 legacy `status: Int` 同口径。
 * keyword 命中口径与迁移前一致：code / name。
 *
 * 默认排序 `created_at desc`（端点现状，补 id desc 决胜保证分页稳定）。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
object ScopeRsqlFilterAdapter {

    private val t = UiamScopes.UIAM_SCOPES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "code" to RsqlFieldSpec.text(t.CODE),
        "name" to RsqlFieldSpec.text(t.NAME),
        "description" to RsqlFieldSpec.text(t.DESCRIPTION),
        "status" to RsqlFieldSpec.short(t.STATUS),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "code" to t.CODE,
        "name" to t.NAME,
        "status" to t.STATUS,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "id" to t.ID
    )

    /** 默认排序（端点现状 + id 决胜）：created_at desc, id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc(), t.ID.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → code / name 关键词 contains（与迁移前 keyword 同口径）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.CODE, t.NAME)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`code,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
