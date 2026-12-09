package net.uiam.core.search

import org.jooq.Condition
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.math.BigDecimal

/**
 * JsonPredicates 双方言契约：PG jsonb 算子 / MySQL JSON 函数。
 *
 * 断言以 jOOQ 按各自方言真实渲染的 SQL 子串（小写）为准；
 * 安全约束：一切用户值只能以绑定参数（?）出现，绝不允许内联进 SQL 文本。
 *
 * **DB coverage gap:** 仅渲染层验证，方言语义未在真实 MySQL/PostgreSQL 上执行。
 */
class JsonPredicatesTest {

    private val pg = JsonPredicates(SQLDialect.POSTGRES)
    private val my = JsonPredicates(SQLDialect.MYSQL)

    private fun render(dialect: SQLDialect, c: Condition): String =
        DSL.using(dialect).render(c).lowercase()

    @Test
    fun `eq renders extraction per dialect`() {
        val pgSql = render(SQLDialect.POSTGRES, pg.eq("f_1", "SECRETVALUE"))
        assertTrue(pgSql.contains("""extensions->>'f_1' = ?"""), pgSql)
        // 用户值绝不能内联
        assertTrue(!pgSql.contains("secretvalue"), pgSql)

        val mySql = render(SQLDialect.MYSQL, my.eq("f_1", "SECRETVALUE"))
        assertTrue(mySql.contains("""json_unquote(json_extract(extensions,'$.f_1')) = ?"""), mySql)
        assertTrue(!mySql.contains("secretvalue"), mySql)
    }

    @Test
    fun `number compare casts per dialect`() {
        val pgSql = render(
            SQLDialect.POSTGRES,
            pg.compareNumber("f_2", CompareOperator.GT, BigDecimal("10"))
        )
        assertTrue(pgSql.contains("cast(extensions->>'f_2' as numeric) > ?"), pgSql)

        val mySql = render(
            SQLDialect.MYSQL,
            my.compareNumber("f_2", CompareOperator.GT, BigDecimal("10"))
        )
        assertTrue(mySql.contains("cast(json_extract(extensions,'\$.f_2') as decimal(65,10)) > ?"), mySql)

        val between = render(
            SQLDialect.MYSQL,
            my.compareNumber("f_2", CompareOperator.BETWEEN, BigDecimal("1"), BigDecimal("9"))
        )
        assertTrue(between.contains(" between ? and ?"), between)
    }

    @Test
    fun `text compare uses text value expr per dialect`() {
        val pgSql = render(SQLDialect.POSTGRES, pg.compareText("f_1", CompareOperator.GTE, "m"))
        assertTrue(pgSql.contains("""extensions->>'f_1' >= ?"""), pgSql)

        val mySql = render(SQLDialect.MYSQL, my.compareText("f_1", CompareOperator.LT, "m"))
        assertTrue(mySql.contains("""json_unquote(json_extract(extensions,'$.f_1')) < ?"""), mySql)

        assertThrows(IllegalStateException::class.java) {
            pg.compareText("f_1", CompareOperator.BETWEEN, "m")
        }
    }

    @Test
    fun `contains uses containment operator on pg and json_contains on mysql`() {
        val pgAny = render(SQLDialect.POSTGRES, pg.contains("f_3", listOf("a", "b"), ContainsMode.ANY))
        assertTrue(pgAny.contains("@>"), pgAny)
        assertTrue(pgAny.contains("""extensions @> cast(? as jsonb)"""), pgAny)
        assertTrue(pgAny.contains(" or "), pgAny)

        // MySQL 分支带缺键守卫（case when extensions is null then null else coalesce(...,0) end）：
        // 键缺失 NULL→false 使 contains-none（=out=）计「不包含」，与 PG 文档包含语义对齐
        // （extensions 整体 NULL 保持 NULL 三值，与 PG `NULL @> x` 一致）——2026-10-04 双库实测裁决。
        val myAny = render(SQLDialect.MYSQL, my.contains("f_3", listOf("a", "b"), ContainsMode.ANY))
        assertTrue(myAny.contains("case when extensions is null then null else coalesce("), myAny)
        assertTrue(myAny.contains("""json_contains(extensions, cast(? as json), '$.f_3'), 0) end"""), myAny)
        assertTrue(myAny.contains(" or "), myAny)

        val myAll = render(SQLDialect.MYSQL, my.contains("f_3", listOf("a", "b"), ContainsMode.ALL))
        assertTrue(myAll.contains(" and "), myAll)
        assertTrue(!myAll.contains(" or "), myAll)
    }

    @Test
    fun `contains array stored wraps pg document in single element array`() {
        // jsonb @> 两侧类型必须一致：MULTISELECT 数组存储的包含判断需 {"f":["v"]} 形态，
        // 标量文档 {"f":"v"} 对数组存储恒为假（PG 冒烟实测踩坑；MySQL json_contains 两者皆可）
        val pgArray = DSL.using(SQLDialect.POSTGRES).renderInlined(
            pg.contains("f_3", listOf("vip"), ContainsMode.ANY, storedAsArray = true)
        )
        assertTrue(pgArray.contains("""cast('{"f_3":["vip"]}' as jsonb)"""), pgArray)

        val pgScalar = DSL.using(SQLDialect.POSTGRES).renderInlined(
            pg.contains("f_3", listOf("vip"), ContainsMode.ANY)
        )
        assertTrue(pgScalar.contains("""cast('{"f_3":"vip"}' as jsonb)"""), pgScalar)

        // MySQL 形态不受 storedAsArray 影响（json_contains 吃标量）；外层缺键守卫同上
        val myArray = render(SQLDialect.MYSQL, my.contains("f_3", listOf("vip"), ContainsMode.ANY, storedAsArray = true))
        assertTrue(myArray.contains("""json_contains(extensions, cast(? as json), '$.f_3'), 0) end"""), myArray)
    }

    @Test
    fun `like is ilike on pg and like on mysql with escape`() {
        val pgSql = render(SQLDialect.POSTGRES, pg.like("f_1", "!%段%!"))
        assertTrue(pgSql.contains("""extensions->>'f_1' ilike ? escape '!'"""), pgSql)
        // 模式串是用户值：只能绑定，不能内联（“段”绝不能出现在 SQL 文本里）
        assertTrue(!pgSql.contains("段"), pgSql)

        val mySql = render(SQLDialect.MYSQL, my.like("f_1", "!%段%!"))
        assertTrue(mySql.contains("""json_unquote(json_extract(extensions,'$.f_1')) like ? escape '!'"""), mySql)
        assertTrue(!mySql.contains("ilike"), mySql)
        assertTrue(!mySql.contains("段"), mySql)
    }

    @Test
    fun `is empty covers null missing and json empty literals`() {
        // 2026-10-04 spec-v1 收敛修正：''（JSON 空串）计空；提取 IS NULL 兜底 PG `->>` 对显式
        // JSON null 的 SQL NULL（MySQL 同态经 'null' 字面量承接）——保证 !=null 恒为 ==null 精确补集。
        // 旧字面量集 ('null','\"\"','[]') 中 '\"\"'（双引号串）系从未命中的死分支，替换为 ''。
        val pgSql = render(SQLDialect.POSTGRES, pg.isEmpty("f_1"))
        assertTrue(pgSql.contains("extensions is null"), pgSql)
        assertTrue(pgSql.contains("jsonb_exists(extensions, 'f_1')"), pgSql)
        assertTrue(pgSql.contains("""extensions->>'f_1' is null"""), pgSql)
        assertTrue(pgSql.contains("""extensions->>'f_1' in ('null', '', '[]')"""), pgSql)

        val mySql = render(SQLDialect.MYSQL, my.isEmpty("f_1"))
        assertTrue(mySql.contains("extensions is null"), mySql)
        assertTrue(mySql.contains("json_contains_path(extensions, 'one', '\$.f_1')"), mySql)
        assertTrue(mySql.contains("in ('null', '', '[]')"), mySql)
    }

    @Test
    fun `is not empty negates the whole empty condition`() {
        val pgSql = render(SQLDialect.POSTGRES, pg.isNotEmpty("f_1"))
        assertTrue(pgSql.contains("not ("), pgSql)
        assertTrue(pgSql.contains("jsonb_exists"), pgSql)

        val mySql = render(SQLDialect.MYSQL, my.isNotEmpty("f_1"))
        assertTrue(mySql.contains("not ("), mySql)
        assertTrue(mySql.contains("json_contains_path"), mySql)
    }

    @Test
    fun `illegal token is rejected by every public entry`() {
        assertThrows(IllegalStateException::class.java) {
            pg.eq("extensions; drop table users; --", "x")
        }
        assertThrows(IllegalStateException::class.java) {
            my.like("f_1' or '1'='1", "%x%")
        }
        assertThrows(IllegalStateException::class.java) {
            pg.contains("f_1;drop", listOf("a"), ContainsMode.ANY)
        }
        assertThrows(IllegalStateException::class.java) {
            my.compareNumber("not-a-token", CompareOperator.GT, BigDecimal.ONE)
        }
        assertThrows(IllegalStateException::class.java) {
            pg.isEmpty("f_1 and true")
        }
    }
}
