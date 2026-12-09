package net.uiam.metadata.attribute.search

import org.jooq.Condition
import org.jooq.SQLDialect
import org.jooq.SortField
import org.jooq.impl.DSL
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * /admv1/attributes 的 RSQL 适配器测试（统一查询标准）。
 *
 * 断言只针对 condition 渲染片段（无 SELECT 列清单恒真问题）；
 * keyword 的 OR 语义用 `" or "` 计数法证伪。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
class AttributeRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(AttributeRsqlFilterAdapter.parse(null))
        assertNull(AttributeRsqlFilterAdapter.parse("  "))
        assertNull(AttributeRsqlFilterAdapter.keyword(null))
        assertNull(AttributeRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `closed-op text selectors compile to typed predicates`() {
        val sql = render(AttributeRsqlFilterAdapter.parse("category==custom;value_type=in=(select,multiselect)")!!)
        assertTrue(sql.contains("category"), sql)
        assertTrue(sql.contains("value_type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `field_key supports contains`() {
        val sql = render(AttributeRsqlFilterAdapter.parse("field_key==*dept*")!!)
        assertTrue(sql.contains("field_key"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `required accepts boolean literal`() {
        val sql = render(AttributeRsqlFilterAdapter.parse("required==true")!!)
        assertTrue(sql.contains("required"), sql)
        assertEquals(
            "required expects a boolean value",
            assertThrows<ProblemException> { AttributeRsqlFilterAdapter.parse("required==yes") }.message
        )
    }

    @Test
    fun `sort_order is numeric and rejects non-numeric values`() {
        val sql = render(AttributeRsqlFilterAdapter.parse("sort_order==3")!!)
        assertTrue(sql.contains("sort_order"), sql)
        assertEquals(
            "sort_order expects a numeric value",
            assertThrows<ProblemException> { AttributeRsqlFilterAdapter.parse("sort_order==top") }.message
        )
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        assertEquals(
            "Unknown filter selector: tenant_id",
            assertThrows<ProblemException> { AttributeRsqlFilterAdapter.parse("tenant_id==1") }.message
        )
        assertEquals(
            "Unknown filter selector: space_id",
            assertThrows<ProblemException> { AttributeRsqlFilterAdapter.parse("space_id==77") }.message
        )
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { AttributeRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "Unknown filter selector: metadata_json",
            assertThrows<ProblemException> { AttributeRsqlFilterAdapter.parse("metadata_json==x") }.message
        )
        checkNotNull(AttributeRsqlFilterAdapter.parse("category==custom,required==true")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over field_key and display_name exactly once`() {
        val sql = render(AttributeRsqlFilterAdapter.keyword("dept")!!)
        assertEquals(1, sql.split(" or ").size - 1, "expected exactly one OR between 2 fields; sql=$sql")
        assertTrue(sql.contains("field_key"), sql)
        assertTrue(sql.contains("display_name"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = AttributeRsqlFilterAdapter.sort("field_key,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to sort_order asc id asc`() {
        val fields = AttributeRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val first = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        val second = DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase()
        assertTrue(first.contains("sort_order"), first)
        assertTrue(first.contains("desc").not(), "default sort_order must be asc, got: $first")
        assertTrue(second.contains("id"), second)
        assertTrue(second.contains("desc").not(), "default id tiebreaker must be asc, got: $second")
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { AttributeRsqlFilterAdapter.sort("metadata_json") }
        assertEquals("Unknown sort field: metadata_json", ex.message)
    }
}
