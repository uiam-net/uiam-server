package net.uiam.connector.core.search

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
 * /admv1/connectors 的 RSQL 适配器测试（统一查询标准）。
 *
 * 断言只针对 condition 渲染片段（无 SELECT 列清单恒真问题）；
 * keyword 的 OR 语义用 `" or "` 计数法证伪。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
class ConnectorConfigRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(ConnectorConfigRsqlFilterAdapter.parse(null))
        assertNull(ConnectorConfigRsqlFilterAdapter.parse("  "))
        assertNull(ConnectorConfigRsqlFilterAdapter.keyword(null))
        assertNull(ConnectorConfigRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `connector_type supports closed ops and name supports contains`() {
        val sql = render(ConnectorConfigRsqlFilterAdapter.parse("connector_type=in=(wecom,github);name==*企业*")!!)
        assertTrue(sql.contains("connector_type"), sql)
        assertTrue(sql.contains("in"), sql)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `enabled accepts boolean literal`() {
        val sql = render(ConnectorConfigRsqlFilterAdapter.parse("enabled==true")!!)
        assertTrue(sql.contains("enabled"), sql)
        assertEquals(
            "enabled expects a boolean value",
            assertThrows<ProblemException> { ConnectorConfigRsqlFilterAdapter.parse("enabled==yes") }.message
        )
    }

    @Test
    fun `created_at accepts range ops with iso-8601 values`() {
        val sql = render(ConnectorConfigRsqlFilterAdapter.parse("created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains(">="), sql)
        assertEquals(
            "created_at expects an ISO-8601 datetime value",
            assertThrows<ProblemException> { ConnectorConfigRsqlFilterAdapter.parse("created_at=ge=now") }.message
        )
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        assertEquals(
            "Unknown filter selector: tenant_id",
            assertThrows<ProblemException> { ConnectorConfigRsqlFilterAdapter.parse("tenant_id==1") }.message
        )
        assertEquals(
            "Unknown filter selector: space_id",
            assertThrows<ProblemException> { ConnectorConfigRsqlFilterAdapter.parse("space_id==3003") }.message
        )
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { ConnectorConfigRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "Unknown filter selector: config",
            assertThrows<ProblemException> { ConnectorConfigRsqlFilterAdapter.parse("config==x") }.message
        )
        checkNotNull(ConnectorConfigRsqlFilterAdapter.parse("enabled==true,name==x")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over connector_type and name exactly once`() {
        val sql = render(ConnectorConfigRsqlFilterAdapter.keyword("wecom")!!)
        assertEquals(1, sql.split(" or ").size - 1, "expected exactly one OR between 2 fields; sql=$sql")
        assertTrue(sql.contains("connector_type"), sql)
        assertTrue(sql.contains("name"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = ConnectorConfigRsqlFilterAdapter.sort("name,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to created_at desc id desc`() {
        val fields = ConnectorConfigRsqlFilterAdapter.sort(null)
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
        val ex = assertThrows<ProblemException> { ConnectorConfigRsqlFilterAdapter.sort("config") }
        assertEquals("Unknown sort field: config", ex.message)
    }
}
