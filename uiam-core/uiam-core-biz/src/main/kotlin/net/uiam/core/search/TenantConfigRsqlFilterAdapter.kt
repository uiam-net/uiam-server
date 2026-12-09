package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.TenantConfigs
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1/tenant-configs 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * `tenant_id` 故意不在白名单——本端点按租户维度查询，目标租户由 legacy 参数
 * `tenantId`（系统管理员语义）在 controller 层解析，基线谓词在仓储层强制追加，
 * 查询语言不能绕过。`config_value` / `default_value`（CLOB）不开放查询。
 * 默认排序保留该端点现状：`updated_at desc, created_at desc`。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object TenantConfigRsqlFilterAdapter {

    private val t = TenantConfigs.TENANT_CONFIGS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "config_key" to RsqlFieldSpec.text(t.CONFIG_KEY),
        "config_group" to RsqlFieldSpec.text(t.CONFIG_GROUP, RsqlOperator.CLOSED_OPS),
        "data_type" to RsqlFieldSpec.text(t.DATA_TYPE, RsqlOperator.CLOSED_OPS),
        "is_public" to RsqlFieldSpec.bool(t.IS_PUBLIC),
        "is_encrypted" to RsqlFieldSpec.bool(t.IS_ENCRYPTED),
        "is_readonly" to RsqlFieldSpec.bool(t.IS_READONLY),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "config_key" to t.CONFIG_KEY,
        "config_group" to t.CONFIG_GROUP,
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：updated_at desc, created_at desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.UPDATED_AT.desc(), t.CREATED_AT.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 配置键/描述的关键词 contains（config_key/description 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.CONFIG_KEY, t.DESCRIPTION)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`config_key,-updated_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
