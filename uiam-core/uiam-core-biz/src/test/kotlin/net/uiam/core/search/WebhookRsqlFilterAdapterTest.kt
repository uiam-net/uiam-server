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
 * /sysv1/webhooks + /admv1/webhooks 的 RSQL 适配器测试（统一查询标准）。
 */
class WebhookRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(WebhookRsqlFilterAdapter.parse(null))
        assertNull(WebhookRsqlFilterAdapter.parse("  "))
        assertNull(WebhookRsqlFilterAdapter.keyword(null))
        assertNull(WebhookRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `status compiles to typed predicate`() {
        val sql = render(WebhookRsqlFilterAdapter.parse("status==1")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("1"), sql)
    }

    @Test
    fun `name supports contains`() {
        val sql = render(WebhookRsqlFilterAdapter.parse("name==*告警*")!!)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `content_type closed ops reject range operator`() {
        assertEquals(
            "content_type supports == != =in= =out= only, got: =ge=",
            assertThrows<ProblemException> { WebhookRsqlFilterAdapter.parse("content_type=ge=application/json") }.message
        )
    }

    @Test
    fun `updated_at supports iso range`() {
        val sql = render(WebhookRsqlFilterAdapter.parse("updated_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("updated_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { WebhookRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { WebhookRsqlFilterAdapter.parse("space_id==0") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { WebhookRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { WebhookRsqlFilterAdapter.parse("status==abc") }.message
        )
        checkNotNull(WebhookRsqlFilterAdapter.parse("status==1,name==a")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over name and url`() {
        val sql = render(WebhookRsqlFilterAdapter.keyword("回调")!!)
        assertTrue(sql.contains(" or "), sql)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("url"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = WebhookRsqlFilterAdapter.sort("name,-updated_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to updated_at desc`() {
        val fields = WebhookRsqlFilterAdapter.sort(null)
        assertEquals(1, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("updated_at"), sql)
        assertTrue(sql.contains("desc"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { WebhookRsqlFilterAdapter.sort("events") }
        assertEquals("Unknown sort field: events", ex.message)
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
