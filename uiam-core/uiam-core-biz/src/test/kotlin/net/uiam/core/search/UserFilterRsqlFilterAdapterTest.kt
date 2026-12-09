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
 * /admv1/user-filters 的 RSQL 适配器测试（统一查询标准）。
 */
class UserFilterRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(UserFilterRsqlFilterAdapter.parse(null))
        assertNull(UserFilterRsqlFilterAdapter.parse("  "))
        assertNull(UserFilterRsqlFilterAdapter.keyword(null))
        assertNull(UserFilterRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `name supports contains`() {
        val sql = render(UserFilterRsqlFilterAdapter.parse("name==*在职*")!!)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `name rejects in multi-value operator`() {
        // name 是开放文本（TEXT_OPS：== !=），=in= 只属于封闭值域列
        assertEquals(
            "name supports == != only, got: =in=",
            assertThrows<ProblemException> { UserFilterRsqlFilterAdapter.parse("name=in=(VIP,在职)") }.message
        )
    }

    @Test
    fun `created_at supports iso range`() {
        val sql = render(UserFilterRsqlFilterAdapter.parse("created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant space and owner selectors are not whitelisted`() {
        // owner 隔离是本资源的核心安全契约，绝不可由查询语言表达
        val ex = assertThrows<ProblemException> { UserFilterRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { UserFilterRsqlFilterAdapter.parse("space_id==0") }
        assertThrows<ProblemException> { UserFilterRsqlFilterAdapter.parse("owner_user_id==55") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { UserFilterRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "created_at expects an ISO-8601 datetime value",
            assertThrows<ProblemException> { UserFilterRsqlFilterAdapter.parse("created_at=ge=today") }.message
        )
        checkNotNull(UserFilterRsqlFilterAdapter.parse("name==a,name==b")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword matches name only`() {
        val sql = render(UserFilterRsqlFilterAdapter.keyword("VIP")!!)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("vip"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = UserFilterRsqlFilterAdapter.sort("name,-updated_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to created_at desc`() {
        val fields = UserFilterRsqlFilterAdapter.sort(null)
        assertEquals(1, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains("desc"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { UserFilterRsqlFilterAdapter.sort("filter_json") }
        assertEquals("Unknown sort field: filter_json", ex.message)
    }
}
