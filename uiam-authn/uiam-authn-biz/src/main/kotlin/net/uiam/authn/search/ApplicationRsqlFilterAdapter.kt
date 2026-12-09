package net.uiam.authn.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.authn.domain.entity.ApplicationTypeVocabulary
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.AuthnApplications
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/applications 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 DB 列名；`tenant_id` 故意不在白名单——租户上下文
 * 来自会话（UserContext），且基线谓词（tenant + 软删）由仓储层强制追加
 * （见 ApplicationRepository.pageAppsByTenantFilter），不由查询语言表达。
 * 默认排序保留端点现状 `created_at desc`（补 id desc 决胜保证分页稳定）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object ApplicationRsqlFilterAdapter {

    private val t = AuthnApplications.AUTHN_APPLICATIONS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "client_id" to RsqlFieldSpec.text(t.CLIENT_ID),
        "name" to RsqlFieldSpec.text(t.NAME),
        // type 接受对外词表（WEB/SPA/NATIVE/SERVICE）与内部值双轨（028 词表统一）
        "type" to RsqlFieldSpec.of(t.TYPE, RsqlOperator.CLOSED_OPS) { raw ->
            ApplicationTypeVocabulary.toInternal(raw)
        },
        "status" to RsqlFieldSpec.short(t.STATUS),
        "is_third_party" to RsqlFieldSpec.bool(t.IS_THIRD_PARTY),
        "authentication_method" to RsqlFieldSpec.text(t.AUTHENTICATION_METHOD, RsqlOperator.CLOSED_OPS),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "client_id" to t.CLIENT_ID,
        "name" to t.NAME,
        "type" to t.TYPE,
        "status" to t.STATUS,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：created_at desc, id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc(), t.ID.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 应用名/客户端ID 的关键词 contains（name/client_id 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.NAME, t.CLIENT_ID)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`created_at,-name`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
