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

/**
 * /sysv1/tenants 的 RSQL 适配器测试（统一查询标准）。
 */
class TenantRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(TenantRsqlFilterAdapter.parse(null))
        assertNull(TenantRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `status compiles to short typed equality`() {
        val sql = render(TenantRsqlFilterAdapter.parse("status==1")!!)
        assertTrue(sql.contains("status"), sql)
    }

    @Test
    fun `name supports contains`() {
        val sql = render(TenantRsqlFilterAdapter.parse("name==*科技*")!!)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `partial wildcard is rejected`() {
        // unilibs 5.0.0 起通配形状在语法层校验（仅 *value* 全包裹合法），非全包裹按标准原文报语法错
        val ex = assertThrows<ProblemException> { TenantRsqlFilterAdapter.parse("code==zhen*") }
        assertEquals("Invalid RSQL filter syntax", ex.message)
    }

    @Test
    fun `expire time supports iso range`() {
        val sql = render(TenantRsqlFilterAdapter.parse("expire_time=lt=2026-12-31T23:59:59")!!)
        assertTrue(sql.contains("expire_time"), sql)
        assertTrue(sql.contains("<"), sql)
    }

    @Test
    fun `keyword ors over name and code`() {
        val sql = render(TenantRsqlFilterAdapter.keyword("acme")!!)
        assertTrue(sql.contains("or"), sql)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("code"), sql)
    }

    @Test
    fun `sort whitelist and default`() {
        val fields: List<SortField<*>> = TenantRsqlFilterAdapter.sort("-created_at")
        assertEquals(1, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase().contains("desc"))

        val defaults = TenantRsqlFilterAdapter.sort(null)
        assertEquals(2, defaults.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(defaults[0]).lowercase().contains("created_at"))
    }

    @Test
    fun `unknown selector and sort field are rejected`() {
        assertEquals(
            "Unknown filter selector: quota_users",
            assertThrows<ProblemException> { TenantRsqlFilterAdapter.parse("quota_users==10") }.message
        )
        assertEquals(
            "Unknown sort field: deleted_by",
            assertThrows<ProblemException> { TenantRsqlFilterAdapter.sort("deleted_by") }.message
        )
    }

    @Test
    fun `status requires numeric value`() {
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { TenantRsqlFilterAdapter.parse("status==active") }.message
        )
    }
}
