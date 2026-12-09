package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.TenantTenants
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1/tenants 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * tenant_tenants 是全局表（系统管理员资源），无租户谓词；基线仅软删（见仓储层）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object TenantRsqlFilterAdapter {

    private val t = TenantTenants.TENANT_TENANTS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "code" to RsqlFieldSpec.text(t.CODE),
        "name" to RsqlFieldSpec.text(t.NAME),
        "status" to RsqlFieldSpec.short(t.STATUS),
        "expire_time" to RsqlFieldSpec.dateTime(t.EXPIRE_TIME),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "name" to t.NAME,
        "code" to t.CODE,
        "id" to t.ID
    )

    /** 默认排序（基线标准）：created_at desc, id desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc(), t.ID.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 租户名称/代码的关键词 contains。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.NAME, t.CODE)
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
