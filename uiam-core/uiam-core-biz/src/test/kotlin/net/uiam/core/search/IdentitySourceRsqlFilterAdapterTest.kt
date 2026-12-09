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
 * /sysv1/identity-sources 的 RSQL 适配器测试（统一查询标准）。
 */
class IdentitySourceRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(IdentitySourceRsqlFilterAdapter.parse(null))
        assertNull(IdentitySourceRsqlFilterAdapter.parse("  "))
        assertNull(IdentitySourceRsqlFilterAdapter.keyword(null))
        assertNull(IdentitySourceRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `name and type compile to typed predicates`() {
        val sql = render(IdentitySourceRsqlFilterAdapter.parse("name==*ldap*;type=in=(LDAP,AD)")!!)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `sync_enabled supports boolean closed ops`() {
        val sql = render(IdentitySourceRsqlFilterAdapter.parse("sync_enabled==true")!!)
        assertTrue(sql.contains("sync_enabled"), sql)
        assertEquals(
            "sync_enabled expects a boolean value",
            assertThrows<ProblemException> { IdentitySourceRsqlFilterAdapter.parse("sync_enabled==yes") }.message
        )
    }

    @Test
    fun `last_synced_at supports iso range`() {
        val sql = render(IdentitySourceRsqlFilterAdapter.parse("last_synced_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("last_synced_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant selector is not whitelisted`() {
        val ex = assertThrows<ProblemException> { IdentitySourceRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { IdentitySourceRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { IdentitySourceRsqlFilterAdapter.parse("status==enabled") }.message
        )
        checkNotNull(IdentitySourceRsqlFilterAdapter.parse("status==1,type==LDAP")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over name and code`() {
        val sql = render(IdentitySourceRsqlFilterAdapter.keyword("ad")!!)
        assertTrue(sql.contains("or"), sql)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("code"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = IdentitySourceRsqlFilterAdapter.sort("code,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = IdentitySourceRsqlFilterAdapter.sort(null)
        assertEquals(1, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains("desc"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { IdentitySourceRsqlFilterAdapter.sort("config") }
        assertEquals("Unknown sort field: config", ex.message)
    }

    @Test
    fun `legacy params merge into standard filter`() {
        val merged = RsqlFilters.merge(
            null,
            listOf(
                "type==LDAP".takeIf { true },
                null
            )
        )
        assertEquals("type==LDAP", merged)
    }

    @Test
    fun `sovereignty_mode and tunnel_status selectors render`() {
        val sql = render(IdentitySourceRsqlFilterAdapter.parse("sovereignty_mode==erp_master;tunnel_status==online")!!)
        assertTrue(sql.contains("sovereignty_mode"), sql)
        assertTrue(sql.contains("erp_master"), sql)
        assertTrue(sql.contains("tunnel_status"), sql)
        assertTrue(sql.contains("online"), sql)
        // 白名单排序：新 sort 字段可渲染为 SortField
        val sorts: List<SortField<*>> = IdentitySourceRsqlFilterAdapter.sort("sovereignty_mode,-tunnel_status,last_heartbeat_at")
        assertEquals(3, sorts.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(sorts[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(sorts[1]).contains("desc"))
    }

    @Test
    fun `pass_through_auth_enabled and writeback_enabled selectors render`() {
        val sql = render(IdentitySourceRsqlFilterAdapter.parse("pass_through_auth_enabled==true,writeback_enabled==false")!!)
        assertTrue(sql.contains("pass_through_auth_enabled"), sql)
        assertTrue(sql.contains("writeback_enabled"), sql)
        assertEquals(
            "pass_through_auth_enabled expects a boolean value",
            assertThrows<ProblemException> { IdentitySourceRsqlFilterAdapter.parse("pass_through_auth_enabled==yes") }.message
        )
    }

    @Test
    fun `space_uuid selector renders a scalar subquery on tenant_spaces for postgres and mysql`() {
        // 无别名标量子查询在 WHERE 上下文渲染完整子查询（带别名只会渲染别名，非法 SQL）
        val postgres = render(IdentitySourceRsqlFilterAdapter.parse("space_uuid==01980000-0000-7000-8000-00000000aa02")!!)
        assertTrue(postgres.contains("select"), postgres)
        assertTrue(postgres.contains("tenant_spaces"), postgres)
        assertTrue(postgres.contains("identity_identity_sources"), postgres)
        assertTrue(postgres.contains("space_id"), postgres)
        val mysql = DSL.using(SQLDialect.MYSQL).renderInlined(IdentitySourceRsqlFilterAdapter.parse("space_uuid!=abc")!!).lowercase()
        assertTrue(mysql.contains("select"), mysql)
        assertTrue(mysql.contains("tenant_spaces"), mysql)
        assertTrue(mysql.contains("<>"), mysql)
    }

    @Test
    fun `unknown selector tenant_id still rejected`() {
        val ex = assertThrows<ProblemException> { IdentitySourceRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        // sort 白名单同样不含 tenant_id
        assertEquals("Unknown sort field: tenant_id", assertThrows<ProblemException> { IdentitySourceRsqlFilterAdapter.sort("tenant_id") }.message)
    }
}
