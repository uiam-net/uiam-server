package net.uiam.dept.search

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
 * /v1/user-groups 的 RSQL 适配器测试（统一查询标准，照 core 适配器测试样式）。
 */
class UserGroupRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(UserGroupRsqlFilterAdapter.parse(null))
        assertNull(UserGroupRsqlFilterAdapter.parse("  "))
        assertNull(UserGroupRsqlFilterAdapter.keyword(null))
        assertNull(UserGroupRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `type closed ops compile to typed predicates`() {
        val sql = render(UserGroupRsqlFilterAdapter.parse("type==static;status==1")!!)
        assertTrue(sql.contains("type"), sql)
        assertTrue(sql.contains("status"), sql)
    }

    @Test
    fun `name and code support contains`() {
        val sql = render(UserGroupRsqlFilterAdapter.parse("name==*管理员*")!!)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `created_at supports iso range`() {
        val sql = render(UserGroupRsqlFilterAdapter.parse("created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { UserGroupRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { UserGroupRsqlFilterAdapter.parse("space_id==0") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { UserGroupRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { UserGroupRsqlFilterAdapter.parse("status==active") }.message
        )
        assertEquals(
            "type supports == != =in= =out= only, got: =ge=",
            assertThrows<ProblemException> { UserGroupRsqlFilterAdapter.parse("type=ge=static") }.message
        )
        checkNotNull(UserGroupRsqlFilterAdapter.parse("type==static,status==1")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over name and code`() {
        val sql = render(UserGroupRsqlFilterAdapter.keyword("admin")!!)
        assertTrue(sql.contains(" or "), sql)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("code"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = UserGroupRsqlFilterAdapter.sort("name,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to created_at desc`() {
        val fields = UserGroupRsqlFilterAdapter.sort(null)
        assertEquals(1, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains("desc"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { UserGroupRsqlFilterAdapter.sort("dynamic_rule") }
        assertEquals("Unknown sort field: dynamic_rule", ex.message)
    }

    @Test
    fun `legacy params merge into standard filter`() {
        val merged = RsqlFilters.merge(
            null,
            listOf(
                "status==1".takeIf { true },
                null
            )
        )
        assertEquals("status==1", merged)
    }
}
