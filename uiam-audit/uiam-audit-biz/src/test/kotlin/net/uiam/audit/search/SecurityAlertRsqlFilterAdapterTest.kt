package net.uiam.audit.search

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
 * /sysv1|admv1/security-alerts 的 RSQL 适配器测试（统一查询标准）。
 *
 * 断言只针对 condition 渲染片段（无 SELECT 列清单恒真问题）；
 * keyword 的 OR 语义用 `" or "` 计数法证伪。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
class SecurityAlertRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(SecurityAlertRsqlFilterAdapter.parse(null))
        assertNull(SecurityAlertRsqlFilterAdapter.parse("  "))
        assertNull(SecurityAlertRsqlFilterAdapter.keyword(null))
        assertNull(SecurityAlertRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `enum-like text selectors compile to typed predicates`() {
        val sql = render(SecurityAlertRsqlFilterAdapter.parse("alert_type==brute_force;status=in=(open,resolved)")!!)
        assertTrue(sql.contains("alert_type"), sql)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `severity supports closed ops only`() {
        val sql = render(SecurityAlertRsqlFilterAdapter.parse("severity!=low")!!)
        assertTrue(sql.contains("<>"), sql)
        assertEquals(
            "severity supports == != =in= =out= only, got: =gt=",
            assertThrows<ProblemException> { SecurityAlertRsqlFilterAdapter.parse("severity=gt=low") }.message
        )
    }

    @Test
    fun `identity_id is numeric and rejects non-numeric values`() {
        val sql = render(SecurityAlertRsqlFilterAdapter.parse("identity_id==123")!!)
        assertTrue(sql.contains("identity_id"), sql)
        assertEquals(
            "identity_id expects a numeric value",
            assertThrows<ProblemException> { SecurityAlertRsqlFilterAdapter.parse("identity_id==abc") }.message
        )
    }

    @Test
    fun `occurred_at accepts range ops with iso-8601 values`() {
        val sql = render(SecurityAlertRsqlFilterAdapter.parse("occurred_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("occurred_at"), sql)
        assertTrue(sql.contains(">="), sql)
        assertEquals(
            "occurred_at expects an ISO-8601 datetime value",
            assertThrows<ProblemException> { SecurityAlertRsqlFilterAdapter.parse("occurred_at=ge=yesterday") }.message
        )
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        assertEquals(
            "Unknown filter selector: tenant_id",
            assertThrows<ProblemException> { SecurityAlertRsqlFilterAdapter.parse("tenant_id==1") }.message
        )
        assertEquals(
            "Unknown filter selector: space_id",
            assertThrows<ProblemException> { SecurityAlertRsqlFilterAdapter.parse("space_id==1") }.message
        )
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { SecurityAlertRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "Unknown filter selector: detail",
            assertThrows<ProblemException> { SecurityAlertRsqlFilterAdapter.parse("detail==x") }.message
        )
        checkNotNull(SecurityAlertRsqlFilterAdapter.parse("status==1,severity==high")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over username and client_ip exactly once`() {
        val sql = render(SecurityAlertRsqlFilterAdapter.keyword("admin")!!)
        assertEquals(1, sql.split(" or ").size - 1, "expected exactly one OR between 2 fields; sql=$sql")
        assertTrue(sql.contains("username"), sql)
        assertTrue(sql.contains("client_ip"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = SecurityAlertRsqlFilterAdapter.sort("occurred_at,-severity")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to occurred_at desc id desc`() {
        val fields = SecurityAlertRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val first = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        val second = DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase()
        assertTrue(first.contains("occurred_at"), first)
        assertTrue(first.contains("desc"), first)
        assertTrue(second.contains("id"), second)
        assertTrue(second.contains("desc"), second)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { SecurityAlertRsqlFilterAdapter.sort("detail") }
        assertEquals("Unknown sort field: detail", ex.message)
    }
}
