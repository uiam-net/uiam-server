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
 * /admv1/spaces/permissions 的 RSQL 适配器测试（统一查询标准）。
 *
 * 断言只针对 condition 渲染片段（无 SELECT 列清单恒真问题）；
 * keyword 的 OR 语义用 `" or "` 计数法证伪。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
class PermissionRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(PermissionRsqlFilterAdapter.parse(null))
        assertNull(PermissionRsqlFilterAdapter.parse("  "))
        assertNull(PermissionRsqlFilterAdapter.keyword(null))
        assertNull(PermissionRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `status and type compile to typed predicates`() {
        val sql = render(PermissionRsqlFilterAdapter.parse("status==1;type=in=(api,menu)")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `code supports contains`() {
        val sql = render(PermissionRsqlFilterAdapter.parse("code==*user*")!!)
        assertTrue(sql.contains("code"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `is_system accepts boolean literal`() {
        val sql = render(PermissionRsqlFilterAdapter.parse("is_system==false")!!)
        assertTrue(sql.contains("is_system"), sql)
        assertEquals(
            "is_system expects a boolean value",
            assertThrows<ProblemException> { PermissionRsqlFilterAdapter.parse("is_system==yes") }.message
        )
    }

    @Test
    fun `tenant selector is not whitelisted`() {
        val ex = assertThrows<ProblemException> { PermissionRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { PermissionRsqlFilterAdapter.parse("space_id==1") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { PermissionRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { PermissionRsqlFilterAdapter.parse("status==abc") }.message
        )
        checkNotNull(PermissionRsqlFilterAdapter.parse("status==1,name==x")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over code and name exactly once`() {
        val sql = render(PermissionRsqlFilterAdapter.keyword("user")!!)
        assertEquals(1, sql.split(" or ").size - 1, "expected exactly one OR between 2 fields; sql=$sql")
        assertTrue(sql.contains("code"), sql)
        assertTrue(sql.contains("name"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = PermissionRsqlFilterAdapter.sort("code,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = PermissionRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("sort_order"), sql)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase().contains("created_at"))
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { PermissionRsqlFilterAdapter.sort("resource_type") }
        assertEquals("Unknown sort field: resource_type", ex.message)
    }
}
