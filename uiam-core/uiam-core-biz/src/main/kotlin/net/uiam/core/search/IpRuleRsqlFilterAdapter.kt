package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.SysIpRules
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1/ip-rules 与 /admv1/ip-rules 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 DB 列名；`tenant_id` / `space_id` 故意不在白名单——
 * 作用域基线（controller scope() 解析出的 tenant + space + 软删）由仓储层强制追加。
 * 默认排序保留该端点现状：`priority asc, created_at desc`（优先级小的先匹配）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object IpRuleRsqlFilterAdapter {

    private val t = SysIpRules.SYS_IP_RULES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "name" to RsqlFieldSpec.text(t.NAME),
        "rule_type" to RsqlFieldSpec.text(t.RULE_TYPE, RsqlOperator.CLOSED_OPS),
        "ip_or_cidr" to RsqlFieldSpec.text(t.IP_OR_CIDR),
        "scope" to RsqlFieldSpec.text(t.SCOPE, RsqlOperator.CLOSED_OPS),
        "priority" to RsqlFieldSpec.int(t.PRIORITY),
        "status" to RsqlFieldSpec.int(t.STATUS),
        "expire_at" to RsqlFieldSpec.dateTime(t.EXPIRE_AT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "priority" to t.PRIORITY,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "name" to t.NAME,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：priority asc, created_at desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.PRIORITY.asc(), t.CREATED_AT.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 规则名/IP段的关键词 contains（name/ip_or_cidr 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.NAME, t.IP_OR_CIDR)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`priority,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
