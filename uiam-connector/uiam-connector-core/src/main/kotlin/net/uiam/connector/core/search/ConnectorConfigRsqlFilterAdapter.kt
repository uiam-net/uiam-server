package net.uiam.connector.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.ConnectorConfigs
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/connectors 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 connector_configs 真实列；`tenant_id` / `space_id`
 * 故意不在白名单——space_id 来自路径参数解析（resolveSpaceInternalId），是基线谓词
 * 而非查询语言表达式（见 ConnectorConfigService.listPageByFilter）。
 *
 * 默认排序保留端点现状 `created_at desc`（补 id desc 决胜保证分页稳定）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object ConnectorConfigRsqlFilterAdapter {

    private val t = ConnectorConfigs.CONNECTOR_CONFIGS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "connector_type" to RsqlFieldSpec.text(t.CONNECTOR_TYPE, RsqlOperator.CLOSED_OPS),
        "name" to RsqlFieldSpec.text(t.NAME),
        "enabled" to RsqlFieldSpec.bool(t.ENABLED),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "connector_type" to t.CONNECTOR_TYPE,
        "name" to t.NAME,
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

    /** q → 类型/名称的关键词 contains。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.CONNECTOR_TYPE, t.NAME)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`name,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
