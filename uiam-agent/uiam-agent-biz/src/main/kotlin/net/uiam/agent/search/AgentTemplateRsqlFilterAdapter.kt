package net.uiam.agent.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.AgentTemplates
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/agent-templates 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 agent_templates 真实列；`tenant_id` 故意不在
 * 白名单——租户上下文来自会话，分页基线「当前租户私有 + tenant_id=0 的系统
 * 内置模板」由仓储层强制追加（见 AgentTemplateRepository.pageByFilter），
 * 不由查询语言表达内部 Long 列。`role_ids/scopes/boundary` 为 JSON 文本列，
 * 同样不进查询语言。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
object AgentTemplateRsqlFilterAdapter {

    private val t = AgentTemplates.AGENT_TEMPLATES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "code" to RsqlFieldSpec.text(t.CODE),
        "name" to RsqlFieldSpec.text(t.NAME),
        "version" to RsqlFieldSpec.text(t.VERSION),
        "risk_level" to RsqlFieldSpec.text(t.RISK_LEVEL, RsqlOperator.CLOSED_OPS),
        "status" to RsqlFieldSpec.short(t.STATUS),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "code" to t.CODE,
        "name" to t.NAME,
        "version" to t.VERSION,
        "risk_level" to t.RISK_LEVEL,
        "status" to t.STATUS,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "id" to t.ID
    )

    /** 默认排序：created_at desc, id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc(), t.ID.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 模板编码/名称的关键词 contains。 */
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
