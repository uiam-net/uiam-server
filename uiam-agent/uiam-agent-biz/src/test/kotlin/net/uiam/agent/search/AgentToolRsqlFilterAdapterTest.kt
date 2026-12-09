package net.uiam.agent.search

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
 * /admv1/agent-tools 的 RSQL 适配器测试（统一查询标准）。
 *
 * 断言只针对 condition 渲染片段（无 SELECT 列清单恒真问题）；
 * keyword 的 OR 语义用 `" or "` 计数法证伪。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
class AgentToolRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(AgentToolRsqlFilterAdapter.parse(null))
        assertNull(AgentToolRsqlFilterAdapter.parse("  "))
        assertNull(AgentToolRsqlFilterAdapter.keyword(null))
        assertNull(AgentToolRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `name supports contains and handler_type supports closed ops`() {
        val sql = render(AgentToolRsqlFilterAdapter.parse("name==*weather*;handler_type=in=(INTERNAL_BEAN,HTTP_WEBHOOK)")!!)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("like"), sql)
        assertTrue(sql.contains("handler_type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `status is numeric short and rejects non-numeric values`() {
        val sql = render(AgentToolRsqlFilterAdapter.parse("status==1")!!)
        assertTrue(sql.contains("status"), sql)
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { AgentToolRsqlFilterAdapter.parse("status==enabled") }.message
        )
    }

    @Test
    fun `created_at accepts range ops with iso-8601 values`() {
        val sql = render(AgentToolRsqlFilterAdapter.parse("created_at=lt=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains("<"), sql)
        assertEquals(
            "created_at expects an ISO-8601 datetime value",
            assertThrows<ProblemException> { AgentToolRsqlFilterAdapter.parse("created_at=lt=now") }.message
        )
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        assertEquals(
            "Unknown filter selector: tenant_id",
            assertThrows<ProblemException> { AgentToolRsqlFilterAdapter.parse("tenant_id==0") }.message
        )
        assertEquals(
            "Unknown filter selector: space_id",
            assertThrows<ProblemException> { AgentToolRsqlFilterAdapter.parse("space_id==1") }.message
        )
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { AgentToolRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "Unknown filter selector: handler_config",
            assertThrows<ProblemException> { AgentToolRsqlFilterAdapter.parse("handler_config==x") }.message
        )
        checkNotNull(AgentToolRsqlFilterAdapter.parse("status==1,name==x")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over name and display_name exactly once`() {
        val sql = render(AgentToolRsqlFilterAdapter.keyword("weather")!!)
        assertEquals(1, sql.split(" or ").size - 1, "expected exactly one OR between 2 fields; sql=$sql")
        assertTrue(sql.contains("name"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = AgentToolRsqlFilterAdapter.sort("name,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to created_at desc id desc`() {
        val fields = AgentToolRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val first = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        val second = DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase()
        assertTrue(first.contains("created_at"), first)
        assertTrue(first.contains("desc"), first)
        assertTrue(second.contains("id"), second)
        assertTrue(second.contains("desc"), second)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { AgentToolRsqlFilterAdapter.sort("input_schema") }
        assertEquals("Unknown sort field: input_schema", ex.message)
    }
}
