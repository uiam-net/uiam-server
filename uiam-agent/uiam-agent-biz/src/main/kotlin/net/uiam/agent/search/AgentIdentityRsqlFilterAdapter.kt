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
 * /admv1/agent-identities 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 identity_agent_identities 真实列；
 * `tenant_id` / `application_id` 故意不在白名单——租户上下文来自会话，
 * 应用过滤用 uuid 由服务层解析，均不由查询语言表达内部 Long 列。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
object AgentIdentityRsqlFilterAdapter {

    private val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "aic" to RsqlFieldSpec.text(t.AIC),
        "aic_type" to RsqlFieldSpec.text(t.AIC_TYPE, RsqlOperator.CLOSED_OPS),
        "aic_status" to RsqlFieldSpec.text(t.AIC_STATUS, RsqlOperator.CLOSED_OPS),
        "aic_issuer" to RsqlFieldSpec.text(t.AIC_ISSUER),
        "ontology_aic" to RsqlFieldSpec.text(t.ONTOLOGY_AIC),
        "cai_serial" to RsqlFieldSpec.text(t.CAI_SERIAL),
        "source" to RsqlFieldSpec.text(t.SOURCE, RsqlOperator.CLOSED_OPS),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "aic" to t.AIC,
        "aic_type" to t.AIC_TYPE,
        "aic_status" to t.AIC_STATUS,
        "source" to t.SOURCE,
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

    /** q → AIC / 签发方的关键词 contains。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.AIC, t.AIC_ISSUER)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`aic,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
