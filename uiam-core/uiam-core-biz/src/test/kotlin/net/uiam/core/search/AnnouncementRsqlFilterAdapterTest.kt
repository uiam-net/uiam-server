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
 * /admv1/announcements 的 RSQL 适配器测试（统一查询标准）。
 */
class AnnouncementRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(AnnouncementRsqlFilterAdapter.parse(null))
        assertNull(AnnouncementRsqlFilterAdapter.parse("  "))
        assertNull(AnnouncementRsqlFilterAdapter.keyword(null))
        assertNull(AnnouncementRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `status and category compile to typed predicates`() {
        val sql = render(AnnouncementRsqlFilterAdapter.parse("status==1;category=in=(system,security)")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("category"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `title supports contains`() {
        val sql = render(AnnouncementRsqlFilterAdapter.parse("title==*维护*")!!)
        assertTrue(sql.contains("title"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `publish_at supports iso range`() {
        val sql = render(AnnouncementRsqlFilterAdapter.parse("publish_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("publish_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { AnnouncementRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { AnnouncementRsqlFilterAdapter.parse("space_id==0") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { AnnouncementRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { AnnouncementRsqlFilterAdapter.parse("status==abc") }.message
        )
        checkNotNull(AnnouncementRsqlFilterAdapter.parse("status==1,category==system")) { "跨字段 OR（R3 全子集）应编译为条件" }
        assertEquals(
            "category supports == != =in= =out= only, got: =ge=",
            assertThrows<ProblemException> { AnnouncementRsqlFilterAdapter.parse("category=ge=system") }.message
        )
    }

    @Test
    fun `keyword ors over title and summary`() {
        val sql = render(AnnouncementRsqlFilterAdapter.keyword("升级")!!)
        assertTrue(sql.contains("or"), sql)
        assertTrue(sql.contains("title"), sql)
        assertTrue(sql.contains("summary"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = AnnouncementRsqlFilterAdapter.sort("publish_at,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to pinned desc then publish_at desc`() {
        val fields = AnnouncementRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("pinned"), sql)
        assertTrue(sql.contains("desc"), sql)
        val second = DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase()
        assertTrue(second.contains("publish_at"), second)
        assertTrue(second.contains("desc"), second)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { AnnouncementRsqlFilterAdapter.sort("content") }
        assertEquals("Unknown sort field: content", ex.message)
    }

    @Test
    fun `legacy params merge into standard filter`() {
        val merged = RsqlFilters.merge(
            null,
            listOf(
                "status==1".takeIf { true },
                "category==system",
                null
            )
        )
        assertEquals("status==1;category==system", merged)
    }
}
