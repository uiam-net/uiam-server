package net.uiam.audit.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.SecurityRiskProfiles
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/risk-profiles 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 security_risk_profiles 真实列；`tenant_id` /
 * `space_id` 故意不在白名单——租户上下文来自会话（RequestContext，缺省 0 =
 * 系统级），基线谓词由仓储层强制追加（见 RiskProfileRepository.pageByFilter）。
 *
 * 默认排序 `current_score desc, id desc`（看板语义：最高风险在前）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
object RiskProfileRsqlFilterAdapter {

    private val t = SecurityRiskProfiles.SECURITY_RISK_PROFILES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "risk_level" to RsqlFieldSpec.text(t.RISK_LEVEL, RsqlOperator.CLOSED_OPS),
        "current_score" to RsqlFieldSpec.int(t.CURRENT_SCORE),
        "username" to RsqlFieldSpec.text(t.USERNAME),
        "computed_at" to RsqlFieldSpec.dateTime(t.COMPUTED_AT),
        "last_event_at" to RsqlFieldSpec.dateTime(t.LAST_EVENT_AT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "risk_level" to t.RISK_LEVEL,
        "current_score" to t.CURRENT_SCORE,
        "username" to t.USERNAME,
        "computed_at" to t.COMPUTED_AT,
        "last_event_at" to t.LAST_EVENT_AT,
        "created_at" to t.CREATED_AT,
        "id" to t.ID
    )

    /** 默认排序（看板语义）：current_score desc, id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CURRENT_SCORE.desc(), t.ID.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 用户名关键词 contains。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.USERNAME)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`current_score,-username`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
