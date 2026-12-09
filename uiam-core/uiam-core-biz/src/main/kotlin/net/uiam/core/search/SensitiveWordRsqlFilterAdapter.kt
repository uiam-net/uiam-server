package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.SortField
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.db.tables.SysSensitiveWords
import tech.zhenbei.unilibs.jooq.rsql.RsqlFieldSpec
import tech.zhenbei.unilibs.jooq.rsql.RsqlOperator
import tech.zhenbei.unilibs.jooq.rsql.rsqlCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlKeywordCondition
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields

/**
 * /sysv1/sensitive-words 与 /admv1/sensitive-words 列表的 RSQL filter 适配器（统一查询标准）。
 *
 * selector 一律 snake_case 对齐 DB 列名；`tenant_id` / `space_id` 故意不在白名单——
 * 作用域基线（controller scope() 解析出的 tenant + space + 软删）由仓储层强制追加。
 * 默认排序保留该端点现状：`created_at desc`。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
object SensitiveWordRsqlFilterAdapter {

    private val t = SysSensitiveWords.SYS_SENSITIVE_WORDS

    private val SPECS: Map<String, RsqlFieldSpec<*>> = mapOf(
        "name" to RsqlFieldSpec.text(t.NAME),
        "word" to RsqlFieldSpec.text(t.WORD),
        "category" to RsqlFieldSpec.text(t.CATEGORY, RsqlOperator.CLOSED_OPS),
        "action" to RsqlFieldSpec.text(t.ACTION, RsqlOperator.CLOSED_OPS),
        "status" to RsqlFieldSpec.int(t.STATUS),
        "created_at" to RsqlFieldSpec.dateTime(t.CREATED_AT),
        "updated_at" to RsqlFieldSpec.dateTime(t.UPDATED_AT)
    )

    private val SORT_FIELDS: Map<String, Field<*>> = mapOf(
        "created_at" to t.CREATED_AT,
        "updated_at" to t.UPDATED_AT,
        "word" to t.WORD,
        "name" to t.NAME,
        "id" to t.ID
    )

    /** 默认排序（端点现状）：created_at desc。 */
    val DEFAULT_SORT: List<SortField<*>> = listOf(t.CREATED_AT.desc())

    /** filter（AND-only RSQL）→ [Condition]；blank → null = 不过滤；非法输入 → INVALID_PARAMETER。 */
    fun parse(filter: String?): Condition? = try {
        rsqlCondition(filter, SPECS)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 filter 参数")
    }

    /** q → 敏感词/词库名的关键词 contains（word/name 的 OR）。 */
    fun keyword(q: String?): Condition? = try {
        rsqlKeywordCondition(q, t.WORD, t.NAME)
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 q 参数")
    }

    /** sort（`word,-created_at`）→ 白名单 [SortField]；blank → 默认排序。 */
    fun sort(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }
}
