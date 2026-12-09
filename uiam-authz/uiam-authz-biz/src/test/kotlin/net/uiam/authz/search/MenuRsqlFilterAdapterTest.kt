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
 * /sysv1/menus 的 RSQL 适配器测试（统一查询标准）。
 *
 * 断言只针对 condition 渲染片段（无 SELECT 列清单恒真问题）；
 * keyword 的 OR 语义用 `" or "` 计数法证伪。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
class MenuRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(MenuRsqlFilterAdapter.parse(null))
        assertNull(MenuRsqlFilterAdapter.parse("  "))
        assertNull(MenuRsqlFilterAdapter.keyword(null))
        assertNull(MenuRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `state and type compile to typed predicates`() {
        val sql = render(MenuRsqlFilterAdapter.parse("state==1;type=in=(1,2)")!!)
        assertTrue(sql.contains("state"), sql)
        assertTrue(sql.contains("type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `label supports contains`() {
        val sql = render(MenuRsqlFilterAdapter.parse("label==*用户*")!!)
        assertTrue(sql.contains("label"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `is_visible accepts boolean literal`() {
        val sql = render(MenuRsqlFilterAdapter.parse("is_visible==true")!!)
        assertTrue(sql.contains("is_visible"), sql)
        assertEquals(
            "is_visible expects a boolean value",
            assertThrows<ProblemException> { MenuRsqlFilterAdapter.parse("is_visible==yes") }.message
        )
    }

    @Test
    fun `tenant selector is not whitelisted`() {
        val ex = assertThrows<ProblemException> { MenuRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { MenuRsqlFilterAdapter.parse("space_id==1") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { MenuRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "state expects a numeric value",
            assertThrows<ProblemException> { MenuRsqlFilterAdapter.parse("state==abc") }.message
        )
        checkNotNull(MenuRsqlFilterAdapter.parse("state==1,label==x")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over label and code exactly once`() {
        val sql = render(MenuRsqlFilterAdapter.keyword("menu")!!)
        assertEquals(1, sql.split(" or ").size - 1, "expected exactly one OR between 2 fields; sql=$sql")
        assertTrue(sql.contains("label"), sql)
        assertTrue(sql.contains("code"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = MenuRsqlFilterAdapter.sort("label,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = MenuRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("sort_order"), sql)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase().contains("id"))
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { MenuRsqlFilterAdapter.sort("parent_id") }
        assertEquals("Unknown sort field: parent_id", ex.message)
    }
}
