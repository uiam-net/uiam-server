package net.uiam.audit.search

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
 * /sysv1/audit-logs 的 RSQL 适配器测试（统一查询标准）。
 */
class AuditLogRsqlFilterAdapterTest {

    private val uuid = "0196f5d6-8d2c-7e4d-88c4-dfe4ee774001"
    private val resolver: (String) -> Long? = { raw -> if (raw == uuid) 42L else raw.toLongOrNull() }

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(AuditLogRsqlFilterAdapter.parse(null, resolver))
        assertNull(AuditLogRsqlFilterAdapter.keyword(null))
    }

    @Test
    fun `audit type accepts enum names case-insensitively`() {
        val sql = render(AuditLogRsqlFilterAdapter.parse("audit_type==authentication", resolver)!!)
        assertTrue(sql.contains("audit_type"), sql)
        assertTrue(sql.contains("authentication"), sql)
    }

    @Test
    fun `unknown enum value is rejected`() {
        assertEquals(
            "Invalid audit_type value: bogus",
            assertThrows<ProblemException> { AuditLogRsqlFilterAdapter.parse("audit_type==bogus", resolver) }.message
        )
    }

    @Test
    fun `user_id resolves uuid to internal id`() {
        val sql = render(AuditLogRsqlFilterAdapter.parse("user_id==$uuid", resolver)!!)
        assertTrue(sql.contains("user_id"), sql)
        assertTrue(sql.contains("42"), sql)
    }

    @Test
    fun `unresolvable user_id keeps legacy empty-result semantics`() {
        val condition = AuditLogRsqlFilterAdapter.parse("user_id==no-such-user", resolver)!!
        val sql = render(condition)
        assertTrue(sql.contains("false"), sql)
    }

    @Test
    fun `user_id accepts in-list of uuids`() {
        val sql = render(AuditLogRsqlFilterAdapter.parse("user_id=in=($uuid,7)", resolver)!!)
        assertTrue(sql.contains("user_id"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `user_id rejects range operators`() {
        val ex = assertThrows<ProblemException> { AuditLogRsqlFilterAdapter.parse("user_id=ge=1", resolver) }
        assertEquals("user_id supports == =in= only, got: =ge=", ex.message)
    }

    @Test
    fun `tenant_code is not a selector`() {
        val ex = assertThrows<ProblemException> { AuditLogRsqlFilterAdapter.parse("tenant_code==acme", resolver) }
        assertEquals("Unknown filter selector: tenant_code", ex.message)
    }

    @Test
    fun `created_at supports iso range and rejects bad format`() {
        val sql = render(AuditLogRsqlFilterAdapter.parse("created_at=le=2026-12-31T23:59:59", resolver)!!)
        assertTrue(sql.contains("<="), sql)
        assertEquals(
            "created_at expects an ISO-8601 datetime value",
            assertThrows<ProblemException> {
                AuditLogRsqlFilterAdapter.parse("created_at=ge=2026/01/01", resolver)
            }.message
        )
    }

    @Test
    fun `target_id accepts numeric eq and rejects non numeric`() {
        val sql = render(AuditLogRsqlFilterAdapter.parse("target_id==42", resolver)!!)
        assertTrue(sql.contains("target_id"), sql)
        assertTrue(sql.contains("42"), sql)
        val inSql = render(AuditLogRsqlFilterAdapter.parse("target_id=in=(42,43)", resolver)!!)
        assertTrue(inSql.contains("in"), inSql)
        assertEquals(
            "Invalid target_id value: not-a-number",
            assertThrows<ProblemException> {
                AuditLogRsqlFilterAdapter.parse("target_id==not-a-number", resolver)
            }.message
        )
    }

    @Test
    fun `target_type filters application timeline`() {
        val sql = render(AuditLogRsqlFilterAdapter.parse("target_type==Application", resolver)!!)
        assertTrue(sql.contains("target_type"), sql)
    }

    @Test
    fun `keyword ors over module description username`() {
        val sql = render(AuditLogRsqlFilterAdapter.keyword("login")!!)
        assertTrue(sql.contains("or"), sql)
        assertTrue(sql.contains("module"), sql)
        assertTrue(sql.contains("username"), sql)
    }

    @Test
    fun `sort whitelist and default`() {
        val fields: List<SortField<*>> = AuditLogRsqlFilterAdapter.sort("-created_at")
        assertEquals(1, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase().contains("desc"))
        assertEquals(2, AuditLogRsqlFilterAdapter.sort(null).size)
        assertEquals(
            "Unknown sort field: tenant_code",
            assertThrows<ProblemException> { AuditLogRsqlFilterAdapter.sort("tenant_code") }.message
        )
    }
}
