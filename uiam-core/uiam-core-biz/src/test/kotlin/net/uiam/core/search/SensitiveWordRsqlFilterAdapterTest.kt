package net.uiam.core.search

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
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters

/**
 * /sysv1/sensitive-words、/admv1/sensitive-words 的 RSQL 适配器测试（统一查询标准）。
 */
class SensitiveWordRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(SensitiveWordRsqlFilterAdapter.parse(null))
        assertNull(SensitiveWordRsqlFilterAdapter.parse("  "))
        assertNull(SensitiveWordRsqlFilterAdapter.keyword(null))
        assertNull(SensitiveWordRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `category and action compile to closed predicates`() {
        val sql = render(SensitiveWordRsqlFilterAdapter.parse("category==politics;action=in=(block,review)")!!)
        assertTrue(sql.contains("category"), sql)
        assertTrue(sql.contains("action"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `word supports contains`() {
        val sql = render(SensitiveWordRsqlFilterAdapter.parse("word==*赌*")!!)
        assertTrue(sql.contains("word"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `created_at supports iso range`() {
        val sql = render(SensitiveWordRsqlFilterAdapter.parse("created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { SensitiveWordRsqlFilterAdapter.parse("tenant_id==0") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { SensitiveWordRsqlFilterAdapter.parse("space_id==0") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { SensitiveWordRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { SensitiveWordRsqlFilterAdapter.parse("status==off") }.message
        )
        assertEquals(
            "action supports == != =in= =out= only, got: =gt=",
            assertThrows<ProblemException> { SensitiveWordRsqlFilterAdapter.parse("action=gt=block") }.message
        )
        checkNotNull(SensitiveWordRsqlFilterAdapter.parse("status==1,category==ad")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over word and name`() {
        val sql = render(SensitiveWordRsqlFilterAdapter.keyword("广告")!!)
        // " or "（带空格）计数，避免被列名 word 的子串 "or" 恒真
        assertEquals(1, sql.split(" or ").size - 1, sql)
        assertTrue(sql.contains("word"), sql)
        assertTrue(sql.contains("name"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = SensitiveWordRsqlFilterAdapter.sort("word,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = SensitiveWordRsqlFilterAdapter.sort(null)
        assertEquals(1, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains("desc"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { SensitiveWordRsqlFilterAdapter.sort("replacement") }
        assertEquals("Unknown sort field: replacement", ex.message)
    }

    @Test
    fun `legacy params merge into standard filter`() {
        val merged = RsqlFilters.merge(
            null,
            listOf(
                "category==porn".takeIf { true },
                "status==1",
                null
            )
        )
        assertEquals("category==porn;status==1", merged)
    }
}
