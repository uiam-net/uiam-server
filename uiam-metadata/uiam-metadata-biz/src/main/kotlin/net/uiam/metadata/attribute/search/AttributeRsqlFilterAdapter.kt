package net.uiam.metadata.attribute.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.MetadataAttributes
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /admv1/attributes 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 metadata_attributes 真实列；`tenant_id` / `space_id`
 * 故意不在白名单——扩展属性是空间级资源，tenant/space 上下文来自会话（SpaceContextFilter），
 * 基线谓词由仓储层强制追加（见 AttributeRepository.pageByFilter），不由查询语言表达。
 *
 * 默认排序保留端点现状 `sort_order asc`（补 id asc 决胜保证分页稳定）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object AttributeRsqlFilterAdapter {

    private val t = MetadataAttributes.METADATA_ATTRIBUTES

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "field_key" to RsqlFieldSpec.text(t.FIELD_KEY),
        "display_name" to RsqlFieldSpec.text(t.DISPLAY_NAME),
        "category" to RsqlFieldSpec.text(t.CATEGORY, RsqlOperator.CLOSED_OPS),
        "value_type" to RsqlFieldSpec.text(t.VALUE_TYPE, RsqlOperator.CLOSED_OPS),
        "source" to RsqlFieldSpec.text(t.SOURCE, RsqlOperator.CLOSED_OPS),
        "required" to RsqlFieldSpec.bool(t.REQUIRED),
        "filterable" to RsqlFieldSpec.bool(t.FILTERABLE),
        "list_visible" to RsqlFieldSpec.bool(t.LIST_VISIBLE),
        "sort_order" to RsqlFieldSpec.int(t.SORT_ORDER),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "field_key" to t.FIELD_KEY,
        "display_name" to t.DISPLAY_NAME,
        "category" to t.CATEGORY,
        "sort_order" to t.SORT_ORDER,
        "created_at" to t.CREATED_AT,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：sort_order asc, id asc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.SORT_ORDER.asc(), t.ID.asc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 机器键/显示名的关键词 contains。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.FIELD_KEY, t.DISPLAY_NAME)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`field_key,-sort_order`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
