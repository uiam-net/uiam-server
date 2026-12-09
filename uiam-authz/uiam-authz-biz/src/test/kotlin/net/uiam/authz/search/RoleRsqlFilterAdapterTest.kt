package net.uiam.authz.search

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
 * /admv1/roles 的 RSQL 适配器测试（统一查询标准）。
 *
 * 断言只针对 condition 渲染片段（无 SELECT 列清单恒真问题）；
 * keyword 的 OR 语义用 `" or "` 计数法证伪。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
class RoleRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(RoleRsqlFilterAdapter.parse(null))
        assertNull(RoleRsqlFilterAdapter.parse("  "))
        assertNull(RoleRsqlFilterAdapter.keyword(null))
        assertNull(RoleRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `status and type compile to typed predicates`() {
        val sql = render(RoleRsqlFilterAdapter.parse("status==1;type=in=(system,custom)")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `name supports contains`() {
        val sql = render(RoleRsqlFilterAdapter.parse("name==*admin*")!!)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `is_builtin accepts boolean literal`() {
        val sql = render(RoleRsqlFilterAdapter.parse("is_builtin==true")!!)
        assertTrue(sql.contains("is_builtin"), sql)
        assertEquals(
            "is_builtin expects a boolean value",
            assertThrows<ProblemException> { RoleRsqlFilterAdapter.parse("is_builtin==yes") }.message
        )
    }

    @Test
    fun `created_at supports iso range`() {
        val sql = render(RoleRsqlFilterAdapter.parse("created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant selector is not whitelisted`() {
        val ex = assertThrows<ProblemException> { RoleRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { RoleRsqlFilterAdapter.parse("space_id==1") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { RoleRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { RoleRsqlFilterAdapter.parse("status==abc") }.message
        )
        checkNotNull(RoleRsqlFilterAdapter.parse("status==1,name==x")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over name and code exactly once`() {
        val sql = render(RoleRsqlFilterAdapter.keyword("ops")!!)
        assertEquals(1, sql.split(" or ").size - 1, "expected exactly one OR between 2 fields; sql=$sql")
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("code"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = RoleRsqlFilterAdapter.sort("name,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = RoleRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase().contains("id"))
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { RoleRsqlFilterAdapter.sort("all_permissions_scope") }
        assertEquals("Unknown sort field: all_permissions_scope", ex.message)
    }
}
