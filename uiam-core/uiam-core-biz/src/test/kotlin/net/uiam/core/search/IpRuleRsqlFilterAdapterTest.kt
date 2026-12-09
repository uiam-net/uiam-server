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
 * /sysv1/ip-rules、/admv1/ip-rules 的 RSQL 适配器测试（统一查询标准）。
 */
class IpRuleRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(IpRuleRsqlFilterAdapter.parse(null))
        assertNull(IpRuleRsqlFilterAdapter.parse("  "))
        assertNull(IpRuleRsqlFilterAdapter.keyword(null))
        assertNull(IpRuleRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `rule_type and status compile to typed predicates`() {
        val sql = render(IpRuleRsqlFilterAdapter.parse("rule_type==blacklist;status=in=(0,1)")!!)
        assertTrue(sql.contains("rule_type"), sql)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `ip_or_cidr supports contains`() {
        val sql = render(IpRuleRsqlFilterAdapter.parse("ip_or_cidr==*192.168*")!!)
        assertTrue(sql.contains("ip_or_cidr"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `priority closed ops and expire_at range`() {
        val sql = render(IpRuleRsqlFilterAdapter.parse("priority=in=(10,50);expire_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("priority"), sql)
        assertTrue(sql.contains("in"), sql)
        assertTrue(sql.contains("expire_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { IpRuleRsqlFilterAdapter.parse("tenant_id==0") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { IpRuleRsqlFilterAdapter.parse("space_id==0") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { IpRuleRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "priority expects a numeric value",
            assertThrows<ProblemException> { IpRuleRsqlFilterAdapter.parse("priority==high") }.message
        )
        assertEquals(
            "rule_type supports == != =in= =out= only, got: =ge=",
            assertThrows<ProblemException> { IpRuleRsqlFilterAdapter.parse("rule_type=ge=blacklist") }.message
        )
        checkNotNull(IpRuleRsqlFilterAdapter.parse("status==1,rule_type==whitelist")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over name and ip_or_cidr`() {
        val sql = render(IpRuleRsqlFilterAdapter.keyword("10.0")!!)
        // " or "（带空格）计数，避免被列名 ip_or_cidr 的子串 "or" 恒真
        assertEquals(1, sql.split(" or ").size - 1, sql)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("ip_or_cidr"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = IpRuleRsqlFilterAdapter.sort("priority,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to priority asc then created_at desc`() {
        val fields = IpRuleRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val first = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(first.contains("priority"), first)
        assertTrue(first.contains("asc"), first)
        val second = DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase()
        assertTrue(second.contains("created_at"), second)
        assertTrue(second.contains("desc"), second)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { IpRuleRsqlFilterAdapter.sort("tenant_id") }
        assertEquals("Unknown sort field: tenant_id", ex.message)
    }

    @Test
    fun `legacy params merge into standard filter`() {
        val merged = RsqlFilters.merge(
            "status==1",
            listOf(
                "rule_type==blacklist".takeIf { true },
                null
            )
        )
        assertEquals("status==1;rule_type==blacklist", merged)
    }
}
