package net.uiam.audit.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.SecurityAlerts
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1|admv1/security-alerts 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 security_alerts 真实列；`tenant_id` / `space_id`
 * 故意不在白名单——租户上下文来自会话（RequestContext，缺省 0 = 系统级），
 * 基线谓词由仓储层强制追加（见 SecurityAlertRepository.pageByFilter），不由查询语言表达。
 *
 * 默认排序保留端点现状 `occurred_at desc`（补 id desc 决胜保证分页稳定）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object SecurityAlertRsqlFilterAdapter {

    private val t = SecurityAlerts.SECURITY_ALERTS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "alert_type" to RsqlFieldSpec.text(t.ALERT_TYPE, RsqlOperator.CLOSED_OPS),
        "severity" to RsqlFieldSpec.text(t.SEVERITY, RsqlOperator.CLOSED_OPS),
        "status" to RsqlFieldSpec.text(t.STATUS, RsqlOperator.CLOSED_OPS),
        "identity_id" to RsqlFieldSpec.long(t.IDENTITY_ID),
        "username" to RsqlFieldSpec.text(t.USERNAME),
        "client_ip" to RsqlFieldSpec.text(t.CLIENT_IP),
        "occurred_at" to RsqlFieldSpec.dateTime(t.OCCURRED_AT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "alert_type" to t.ALERT_TYPE,
        "severity" to t.SEVERITY,
        "status" to t.STATUS,
        "occurred_at" to t.OCCURRED_AT,
        "created_at" to t.CREATED_AT,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：occurred_at desc, id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.OCCURRED_AT.desc(), t.ID.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 用户名/客户端 IP 的关键词 contains。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.USERNAME, t.CLIENT_IP)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`occurred_at,-severity`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
