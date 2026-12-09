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
 * /sysv1/tenant-configs 的 RSQL 适配器测试（统一查询标准）。
 */
class TenantConfigRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(TenantConfigRsqlFilterAdapter.parse(null))
        assertNull(TenantConfigRsqlFilterAdapter.parse("  "))
        assertNull(TenantConfigRsqlFilterAdapter.keyword(null))
        assertNull(TenantConfigRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `config_group and data_type compile to closed predicates`() {
        val sql = render(TenantConfigRsqlFilterAdapter.parse("config_group==security;data_type=in=(STRING,JSON)")!!)
        assertTrue(sql.contains("config_group"), sql)
        assertTrue(sql.contains("data_type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `config_key supports contains`() {
        val sql = render(TenantConfigRsqlFilterAdapter.parse("config_key==*password*")!!)
        assertTrue(sql.contains("config_key"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `boolean selectors support closed ops`() {
        val sql = render(TenantConfigRsqlFilterAdapter.parse("is_public==true;is_readonly==false")!!)
        assertTrue(sql.contains("is_public"), sql)
        assertTrue(sql.contains("is_readonly"), sql)
        assertEquals(
            "is_public expects a boolean value",
            assertThrows<ProblemException> { TenantConfigRsqlFilterAdapter.parse("is_public==1") }.message
        )
    }

    @Test
    fun `updated_at supports iso range`() {
        val sql = render(TenantConfigRsqlFilterAdapter.parse("updated_at=lt=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("updated_at"), sql)
        assertTrue(sql.contains("<"), sql)
    }

    @Test
    fun `tenant selector is not whitelisted`() {
        val ex = assertThrows<ProblemException> { TenantConfigRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { TenantConfigRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "config_group supports == != =in= =out= only, got: =gt=",
            assertThrows<ProblemException> { TenantConfigRsqlFilterAdapter.parse("config_group=gt=security") }.message
        )
        checkNotNull(TenantConfigRsqlFilterAdapter.parse("is_public==true,data_type==JSON")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over config_key and description`() {
        val sql = render(TenantConfigRsqlFilterAdapter.keyword("quota")!!)
        assertTrue(sql.contains("or"), sql)
        assertTrue(sql.contains("config_key"), sql)
        assertTrue(sql.contains("description"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = TenantConfigRsqlFilterAdapter.sort("config_key,-updated_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to updated_at desc then created_at desc`() {
        val fields = TenantConfigRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val first = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(first.contains("updated_at"), first)
        assertTrue(first.contains("desc"), first)
        val second = DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase()
        assertTrue(second.contains("created_at"), second)
        assertTrue(second.contains("desc"), second)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { TenantConfigRsqlFilterAdapter.sort("config_value") }
        assertEquals("Unknown sort field: config_value", ex.message)
    }
}
