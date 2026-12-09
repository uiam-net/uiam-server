package net.uiam.authz.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.AuthzAccessRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/access-requests 与 /v1/user/access-requests 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 authz_access_requests 真实列；`tenant_id` /
 * `requester_membership_id` / `role_id` 故意不在白名单——租户边界（显式谓词 + andTenantIdIfScoped）
 * 与申请人边界（pageMine 基线）由仓储层强制追加（见 AccessRequestRepository）。
 *
 * `status` 为文本枚举码（PENDING/APPROVED/REJECTED/CANCELLED），闭算子白名单；
 * 迁移前 legacy `status` 参数的大小写归一在 controller 合并层保留。
 *
 * 默认排序保留端点现状 `id desc`（雪花单调，分页天然稳定）。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
object AccessRequestRsqlFilterAdapter {

    private val t = AuthzAccessRequests.AUTHZ_ACCESS_REQUESTS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "status" to RsqlFieldSpec.text(t.STATUS, RsqlOperator.CLOSED_OPS),
        "requester_username" to RsqlFieldSpec.text(t.REQUESTER_USERNAME),
        "role_code" to RsqlFieldSpec.text(t.ROLE_CODE),
        "justification" to RsqlFieldSpec.text(t.JUSTIFICATION),
        "decided_at" to RsqlFieldSpec.dateTime(t.DECIDED_AT),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "status" to t.STATUS,
        "requester_username" to t.REQUESTER_USERNAME,
        "role_code" to t.ROLE_CODE,
        "decided_at" to t.DECIDED_AT,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.ID.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 申请人 / 角色码 / 申请理由关键词 contains。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.REQUESTER_USERNAME, t.ROLE_CODE, t.JUSTIFICATION)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`created_at,-status`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
