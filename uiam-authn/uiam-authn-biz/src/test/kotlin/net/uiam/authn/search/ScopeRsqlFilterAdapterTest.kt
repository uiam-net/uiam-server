package net.uiam.authn.search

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
 * /admv1/scopes 列表的 RSQL 适配器测试（统一查询标准）。
 *
 * 可见性基线（当前租户 + 平台预置 tenant_id=0）由仓储层强制追加，
 * `tenant_id` 故意不在白名单——测试锁定这一点。
 * keyword 命中口径与迁移前一致：code / name。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
class ScopeRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter yields null`() {
        assertNull(ScopeRsqlFilterAdapter.parse(null))
        assertNull(ScopeRsqlFilterAdapter.parse("  "))
    }

    @Test
    fun `status compiles to numeric predicate and code name support contains`() {
        val sql = render(ScopeRsqlFilterAdapter.parse("status==1;code==*openid*")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("code"), sql)
    }

    @Test
    fun `created_at supports iso range`() {
        val sql = render(ScopeRsqlFilterAdapter.parse("created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `status only accepts numeric value`() {
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { ScopeRsqlFilterAdapter.parse("status==abc") }.message
        )
    }

    @Test
    fun `tenant selector is not whitelisted`() {
        val ex = assertThrows<ProblemException> { ScopeRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
    }

    @Test
    fun `keyword hits code and name only`() {
        val sql = render(ScopeRsqlFilterAdapter.keyword("openid")!!)
        assertTrue(sql.contains("code"), sql)
        assertTrue(sql.contains("name"), sql)
    }

    @Test
    fun `blank keyword yields null`() {
        assertNull(ScopeRsqlFilterAdapter.keyword(null))
        assertNull(ScopeRsqlFilterAdapter.keyword("  "))
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = ScopeRsqlFilterAdapter.sort("code,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order with id tiebreaker`() {
        val fields = ScopeRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase().contains("id"))
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { ScopeRsqlFilterAdapter.sort("uuid") }
        assertEquals("Unknown sort field: uuid", ex.message)
    }
}
