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
 * /sysv1/configs、/admv1/configs 的 RSQL 适配器测试（统一查询标准）。
 */
class SystemConfigRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(SystemConfigRsqlFilterAdapter.parse(null))
        assertNull(SystemConfigRsqlFilterAdapter.parse("  "))
        assertNull(SystemConfigRsqlFilterAdapter.keyword(null))
        assertNull(SystemConfigRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `category and value_type compile to closed predicates`() {
        val sql = render(SystemConfigRsqlFilterAdapter.parse("category==security;value_type=in=(string,json)")!!)
        assertTrue(sql.contains("category"), sql)
        assertTrue(sql.contains("value_type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `config_key supports contains`() {
        val sql = render(SystemConfigRsqlFilterAdapter.parse("config_key==*password*")!!)
        assertTrue(sql.contains("config_key"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `visible and is_system compile to int predicates`() {
        val sql = render(SystemConfigRsqlFilterAdapter.parse("visible==1;is_system==0")!!)
        assertTrue(sql.contains("visible"), sql)
        assertTrue(sql.contains("is_system"), sql)
    }

    @Test
    fun `updated_at supports iso range`() {
        val sql = render(SystemConfigRsqlFilterAdapter.parse("updated_at=lt=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("updated_at"), sql)
        assertTrue(sql.contains("<"), sql)
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { SystemConfigRsqlFilterAdapter.parse("tenant_id==0") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { SystemConfigRsqlFilterAdapter.parse("space_id==0") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { SystemConfigRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { SystemConfigRsqlFilterAdapter.parse("status==on") }.message
        )
        assertEquals(
            "category supports == != =in= =out= only, got: =gt=",
            assertThrows<ProblemException> { SystemConfigRsqlFilterAdapter.parse("category=gt=security") }.message
        )
        checkNotNull(SystemConfigRsqlFilterAdapter.parse("status==1,category==notify")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over config_key and description`() {
        val sql = render(SystemConfigRsqlFilterAdapter.keyword("login")!!)
        assertTrue(sql.contains("or"), sql)
        assertTrue(sql.contains("config_key"), sql)
        assertTrue(sql.contains("description"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = SystemConfigRsqlFilterAdapter.sort("config_key,-updated_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = SystemConfigRsqlFilterAdapter.sort(null)
        assertEquals(1, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("updated_at"), sql)
        assertTrue(sql.contains("desc"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { SystemConfigRsqlFilterAdapter.sort("config_value") }
        assertEquals("Unknown sort field: config_value", ex.message)
    }

    @Test
    fun `legacy params merge into standard filter`() {
        val merged = RsqlFilters.merge(
            "config_key==security.password_ttl",
            listOf(
                "status==1".takeIf { true },
                null
            )
        )
        assertEquals("config_key==security.password_ttl;status==1", merged)
    }
}
