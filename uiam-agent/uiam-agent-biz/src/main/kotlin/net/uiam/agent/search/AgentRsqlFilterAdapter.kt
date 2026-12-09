package net.uiam.agent.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.IdentityAgentIdentities
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/agents 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * 白名单（裁决 R4）只含登记行自有列：lifecycle_status / agent_code /
 * external_agent_system / aic_status / created_at / updated_at；
 * `owner.user.uuid` / `owner.team.uuid` 等 owner 关联过滤延后 P8。
 * `tenant_id` / `application_id` / `template_id` / `owner_team_id` /
 * `owner_user_id` 故意不在白名单——租户上下文来自会话，关联过滤用 uuid
 * 由服务层解析，均不由查询语言表达内部 Long 列。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
object AgentRsqlFilterAdapter {

    private val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "lifecycle_status" to RsqlFieldSpec.text(t.LIFECYCLE_STATUS, RsqlOperator.CLOSED_OPS),
        "agent_code" to RsqlFieldSpec.text(t.AGENT_CODE),
        "external_agent_system" to RsqlFieldSpec.text(t.EXTERNAL_AGENT_SYSTEM),
        "external_agent_id" to RsqlFieldSpec.text(t.EXTERNAL_AGENT_ID),
        "aic_status" to RsqlFieldSpec.text(t.AIC_STATUS, RsqlOperator.CLOSED_OPS),
        "autonomy_level" to RsqlFieldSpec.text(t.AUTONOMY_LEVEL, RsqlOperator.CLOSED_OPS),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "lifecycle_status" to t.LIFECYCLE_STATUS,
        "agent_code" to t.AGENT_CODE,
        "external_agent_system" to t.EXTERNAL_AGENT_SYSTEM,
        "external_agent_id" to t.EXTERNAL_AGENT_ID,
        "aic_status" to t.AIC_STATUS,
        "autonomy_level" to t.AUTONOMY_LEVEL,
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

    /** q → agent 编码 / 展示名的关键词 contains。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.AGENT_CODE, t.DISPLAY_NAME)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`agent_code,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
