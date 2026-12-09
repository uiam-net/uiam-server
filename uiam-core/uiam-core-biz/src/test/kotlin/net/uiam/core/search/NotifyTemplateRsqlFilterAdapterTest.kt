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
 * /sysv1/notify-templates、/admv1/notify-templates 的 RSQL 适配器测试（统一查询标准）。
 */
class NotifyTemplateRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(NotifyTemplateRsqlFilterAdapter.parse(null))
        assertNull(NotifyTemplateRsqlFilterAdapter.parse("  "))
        assertNull(NotifyTemplateRsqlFilterAdapter.keyword(null))
        assertNull(NotifyTemplateRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `channel and status compile to typed predicates`() {
        val sql = render(NotifyTemplateRsqlFilterAdapter.parse("channel==email;status=in=(0,1)")!!)
        assertTrue(sql.contains("channel"), sql)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `code supports contains`() {
        val sql = render(NotifyTemplateRsqlFilterAdapter.parse("code==*welcome*")!!)
        assertTrue(sql.contains("code"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `updated_at supports iso range`() {
        val sql = render(NotifyTemplateRsqlFilterAdapter.parse("updated_at=lt=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("updated_at"), sql)
        assertTrue(sql.contains("<"), sql)
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { NotifyTemplateRsqlFilterAdapter.parse("tenant_id==0") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { NotifyTemplateRsqlFilterAdapter.parse("space_id==0") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { NotifyTemplateRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { NotifyTemplateRsqlFilterAdapter.parse("status==on") }.message
        )
        assertEquals(
            "channel supports == != =in= =out= only, got: =gt=",
            assertThrows<ProblemException> { NotifyTemplateRsqlFilterAdapter.parse("channel=gt=email") }.message
        )
        checkNotNull(NotifyTemplateRsqlFilterAdapter.parse("status==1,channel==sms")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over code and name`() {
        val sql = render(NotifyTemplateRsqlFilterAdapter.keyword("欢迎")!!)
        assertTrue(sql.contains("or"), sql)
        assertTrue(sql.contains("code"), sql)
        assertTrue(sql.contains("name"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = NotifyTemplateRsqlFilterAdapter.sort("code,-updated_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = NotifyTemplateRsqlFilterAdapter.sort(null)
        assertEquals(1, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("updated_at"), sql)
        assertTrue(sql.contains("desc"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { NotifyTemplateRsqlFilterAdapter.sort("content") }
        assertEquals("Unknown sort field: content", ex.message)
    }

    @Test
    fun `legacy params merge into standard filter`() {
        val merged = RsqlFilters.merge(
            null,
            listOf(
                "channel==sms".takeIf { true },
                "status==1",
                null
            )
        )
        assertEquals("channel==sms;status==1", merged)
    }
}
