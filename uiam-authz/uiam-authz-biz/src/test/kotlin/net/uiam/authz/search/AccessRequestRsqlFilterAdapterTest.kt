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
 * /admv1/access-requests 与 /v1/user/access-requests 的 RSQL 适配器测试（统一查询标准）。
 *
 * 租户边界（tenant_id）与申请人边界（requester_membership_id，pageMine 基线）
 * 由仓储层强制追加，故意不在白名单——测试锁定这一点。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
class AccessRequestRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter yields null`() {
        assertNull(AccessRequestRsqlFilterAdapter.parse(null))
        assertNull(AccessRequestRsqlFilterAdapter.parse("  "))
    }

    @Test
    fun `status compiles to typed predicate with closed ops`() {
        val sql = render(AccessRequestRsqlFilterAdapter.parse("status==PENDING;status=in=(APPROVED,REJECTED)")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `text fields support contains and time fields support iso range`() {
        val sql = render(AccessRequestRsqlFilterAdapter.parse("role_code==*admin*;created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("role_code"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant and requester selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { AccessRequestRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { AccessRequestRsqlFilterAdapter.parse("requester_membership_id==9") }
        assertThrows<ProblemException> { AccessRequestRsqlFilterAdapter.parse("role_id==9") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { AccessRequestRsqlFilterAdapter.parse("broken==") }.message
        )
        assertThrows<ProblemException> { AccessRequestRsqlFilterAdapter.parse("status_x==1") }
    }

    @Test
    fun `keyword hits requester role and justification`() {
        val sql = render(AccessRequestRsqlFilterAdapter.keyword("运维")!!)
        assertTrue(sql.contains("requester_username"), sql)
        assertTrue(sql.contains("role_code"), sql)
        assertTrue(sql.contains("justification"), sql)
    }

    @Test
    fun `blank keyword yields null`() {
        assertNull(AccessRequestRsqlFilterAdapter.keyword(null))
        assertNull(AccessRequestRsqlFilterAdapter.keyword("  "))
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = AccessRequestRsqlFilterAdapter.sort("decided_at,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = AccessRequestRsqlFilterAdapter.sort(null)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("id"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { AccessRequestRsqlFilterAdapter.sort("decision_note") }
        assertEquals("Unknown sort field: decision_note", ex.message)
    }
}
