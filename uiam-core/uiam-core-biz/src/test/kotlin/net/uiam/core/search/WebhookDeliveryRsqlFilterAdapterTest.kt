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
 * /sysv1/webhooks/{id}/deliveries + /admv1 同名的 RSQL 适配器测试（统一查询标准）。
 */
class WebhookDeliveryRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(WebhookDeliveryRsqlFilterAdapter.parse(null))
        assertNull(WebhookDeliveryRsqlFilterAdapter.parse("  "))
        assertNull(WebhookDeliveryRsqlFilterAdapter.keyword(null))
        assertNull(WebhookDeliveryRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `status closed text compiles to equality`() {
        val sql = render(WebhookDeliveryRsqlFilterAdapter.parse("status==failed")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("failed"), sql)
    }

    @Test
    fun `status in multi-value compiles`() {
        val sql = render(WebhookDeliveryRsqlFilterAdapter.parse("status=in=(failed,pending)")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `status rejects range operator`() {
        assertEquals(
            "status supports == != =in= =out= only, got: =ge=",
            assertThrows<ProblemException> { WebhookDeliveryRsqlFilterAdapter.parse("status=ge=failed") }.message
        )
    }

    @Test
    fun `event supports contains and created_at supports iso range`() {
        val contains = render(WebhookDeliveryRsqlFilterAdapter.parse("event==*user*")!!)
        assertTrue(contains.contains("like"), contains)
        val range = render(WebhookDeliveryRsqlFilterAdapter.parse("created_at=lt=2026-01-01T00:00:00")!!)
        assertTrue(range.contains("created_at"), range)
        assertTrue(range.contains("<"), range)
    }

    @Test
    fun `webhook_id and tenant_id are not whitelisted`() {
        // webhook id 是路径参数基线，绝不是 selector；tenant/space 同理
        assertEquals(
            "Unknown filter selector: webhook_id",
            assertThrows<ProblemException> { WebhookDeliveryRsqlFilterAdapter.parse("webhook_id==1") }.message
        )
        assertThrows<ProblemException> { WebhookDeliveryRsqlFilterAdapter.parse("tenant_id==1") }
        assertThrows<ProblemException> { WebhookDeliveryRsqlFilterAdapter.parse("space_id==0") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { WebhookDeliveryRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "http_status expects a numeric value",
            assertThrows<ProblemException> { WebhookDeliveryRsqlFilterAdapter.parse("http_status==abc") }.message
        )
        assertEquals(
            "created_at expects an ISO-8601 datetime value",
            assertThrows<ProblemException> { WebhookDeliveryRsqlFilterAdapter.parse("created_at=ge=yesterday") }.message
        )
    }

    @Test
    fun `keyword ors over event and event_id`() {
        val sql = render(WebhookDeliveryRsqlFilterAdapter.keyword("user.created")!!)
        assertTrue(sql.contains(" or "), sql)
        assertTrue(sql.contains("event"), sql)
        assertTrue(sql.contains("event_id"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = WebhookDeliveryRsqlFilterAdapter.sort("attempt,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to created_at desc`() {
        val fields = WebhookDeliveryRsqlFilterAdapter.sort(null)
        assertEquals(1, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains("desc"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { WebhookDeliveryRsqlFilterAdapter.sort("payload") }
        assertEquals("Unknown sort field: payload", ex.message)
    }

    @Test
    fun `legacy params merge into standard filter`() {
        val merged = RsqlFilters.merge(
            "created_at=ge=2026-01-01T00:00:00",
            listOf("status==failed".takeIf { true }, null)
        )
        assertEquals("created_at=ge=2026-01-01T00:00:00;status==failed", merged)
    }
}
