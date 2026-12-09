package net.uiam.core.search

import org.jooq.Condition
import org.jooq.Field
import org.jooq.impl.DSL
import org.jooq.SQLDialect
import java.math.BigDecimal

enum class ContainsMode { ANY, ALL }
enum class CompareOperator { GT, GTE, LT, LTE, BETWEEN }

/**
 * 扩展属性 JSON 谓词的方言工厂 —— 全项目 MySQL/PG 查询方言分支的唯一集中点。
 * 安全约束：拼入 SQL 的只有白名单函数名与调用方（编译器）传入的元数据 token
 * （唯一来源 AttributeValueValidator.token(雪花id)，已在调用链校验 ^f_\d+$）；
 * 一切用户值经 jOOQ 绑定参数（{0} 模板）。
 * isEmpty 中的 ('null', '', '[]') 是编译期常量字面量，非用户值，可安全内联。
 */
/** jOOQ 3.21 起 Family 枚举并入 SQLDialect，这里接收方言（或其 family()）。 */
class JsonPredicates(private val family: SQLDialect) {

    private val isPg = family == SQLDialect.POSTGRES || family.family() == SQLDialect.POSTGRES
    private val col = "extensions"

    private fun safe(token: String): String {
        check(Regex("^f_\\d+$").matches(token)) { "illegal extension token: $token" }
        return token
    }

    /** 文本值表达式模板（eq/compareText/isEmpty 共用）。 */
    private fun textValueSql(token: String): String {
        safe(token)
        return if (isPg) "$col->>'${safe(token)}'"
        else "json_unquote(json_extract($col,'\$.${safe(token)}'))"
    }

    fun textValueExpr(token: String): Field<String> =
        DSL.field(textValueSql(token), String::class.java)

    private fun numberValueExpr(token: String): Field<BigDecimal> {
        safe(token)
        return if (isPg) DSL.field("cast($col->>'${safe(token)}' as numeric)", BigDecimal::class.java)
        else DSL.field("cast(json_extract($col,'\$.${safe(token)}') as decimal(65,10))", BigDecimal::class.java)
    }

    fun eq(token: String, value: String): Condition = textValueExpr(token).eq(value)

    fun compareText(token: String, op: CompareOperator, value: String): Condition = when (op) {
        CompareOperator.GT -> textValueExpr(token).gt(value)
        CompareOperator.GTE -> textValueExpr(token).ge(value)
        CompareOperator.LT -> textValueExpr(token).lt(value)
        CompareOperator.LTE -> textValueExpr(token).le(value)
        CompareOperator.BETWEEN -> error("text compare 不支持 between，调用方用 in")
    }

    fun compareNumber(token: String, op: CompareOperator, value: BigDecimal, value2: BigDecimal? = null): Condition =
        when (op) {
            CompareOperator.GT -> numberValueExpr(token).gt(value)
            CompareOperator.GTE -> numberValueExpr(token).ge(value)
            CompareOperator.LT -> numberValueExpr(token).lt(value)
            CompareOperator.LTE -> numberValueExpr(token).le(value)
            CompareOperator.BETWEEN -> numberValueExpr(token).between(value, value2 ?: error("between 需要两个值"))
        }

    /** pattern 已由调用方做 ESCAPE '!' 转义；两库均忽略大小写（PG ILIKE / MySQL ci collation）。 */
    fun like(token: String, escapedPattern: String): Condition =
        if (isPg) DSL.condition("${textValueSql(token)} ilike {0} escape '!'", escapedPattern)
        else DSL.condition("${textValueSql(token)} like {0} escape '!'", escapedPattern)

    private fun pgContains(token: String, jsonValue: String, storedAsArray: Boolean): Condition {
        // jsonb @> 要求两侧路径类型一致：数组存储（MULTISELECT）必须包成单元素数组文档，
        // 标量存储（SELECT）用标量文档；MySQL json_contains 两者皆可吃标量。
        val docValue = if (storedAsArray) "[$jsonValue]" else jsonValue
        return DSL.condition("$col @> cast({0} as jsonb)", """{"${safe(token)}":$docValue}""")
    }

    private fun myContains(token: String, jsonValue: String): Condition =
        // 缺键路径的 json_contains 返回 NULL，会与 PG 文档包含（false）分歧：contains-none（=out=）
        // 语境下键缺失行必须计「不包含」→ COALESCE 归 false；extensions 文档整体 NULL 保持 NULL
        // （三值逻辑，NOT 后仍落空，与 PG `NULL @> x` 一致）。contains-any（=in=）语境 0 与 NULL
        // 同为不命中，行为不变（双方言键缺失行均排除，2026-10-04 双库实测裁决）。
        DSL.condition(
            "case when $col is null then null else coalesce(json_contains($col, cast({0} as json), '\$.${safe(token)}'), 0) end",
            jsonValue
        )

    fun contains(
        token: String,
        values: List<String>,
        mode: ContainsMode,
        storedAsArray: Boolean = false
    ): Condition {
        check(values.isNotEmpty()) { "contains 需要至少一个值" }
        return if (mode == ContainsMode.ALL)
            values.map { singleContains(token, it, storedAsArray) }.reduce { a, b -> a.and(b) }
        else
            values.map { singleContains(token, it, storedAsArray) }.reduce { a, b -> a.or(b) }
    }

    private fun singleContains(token: String, value: String, storedAsArray: Boolean): Condition {
        safe(token)
        val jsonValue = """"$value""""
        return if (isPg) pgContains(token, jsonValue, storedAsArray) else myContains(token, jsonValue)
    }

    /**
     * 空语义（2026-10-04 双库实测裁决，spec-v1 收敛）：extensions IS NULL ∨ 键缺失 ∨
     * 提取文本 IS NULL ∨ 提取文本 in ('null', '', '[]')。
     * - `''`：JSON 空字符串计空（旧实现漏计——提取后 0 串不在旧字面量集）；
     * - `IS NULL` 兜底：PG `->>` 对显式 JSON null 返 SQL NULL（旧实现三值落空，==null/!=null 双向
     *   丢失该行）；MySQL 的 JSON null 经 json_unquote 返字符串 'null'，由字面量承接——两分支合力
     *   保证显式 JSON null 在双方言均计空，[isNotEmpty] 恒为 [isEmpty] 的精确补集；
     * - `'null'` 字面量同时承接存量「字面字符串 "null"」（rsql-parser 2.1.0 不保留引号性，==null
     *   与 =="null" 不可区分，见 controller OpenAPI 注记）；
     * - `'[]'`：JSON 空数组计空。
     * 各分支均对行内取值二值化（OR 短路于首分支），不再有三值 NULL 落空态。
     * isEmpty 中的 ('null', '', '[]') 是编译期常量字面量，非用户值，可安全内联。
     */
    fun isEmpty(token: String): Condition {
        val extracted = textValueSql(token)
        val emptyLiteral = DSL.condition("($extracted is null or $extracted in ('null', '', '[]'))")
        val notExists = if (isPg)
            DSL.condition("not jsonb_exists($col, '${safe(token)}')")
        else
            DSL.condition("not json_contains_path($col, 'one', '\$.${safe(token)}')")
        return DSL.condition("$col is null").or(notExists).or(emptyLiteral)
    }

    fun isNotEmpty(token: String): Condition = isEmpty(token).not()
}
