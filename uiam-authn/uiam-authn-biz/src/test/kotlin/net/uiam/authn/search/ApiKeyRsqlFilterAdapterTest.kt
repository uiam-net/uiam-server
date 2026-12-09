package net.uiam.authn.search

import org.jooq.Condition
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.SortField
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * /v1/user/apikeys 的 RSQL 适配器测试（统一查询标准）。
 *
 * 该适配器刻意不提供 keyword（name 在 secret_metadata JSON 内，无双库一致的
 * JSON contains 方案）——测试同时锁定这一点（无 keyword 函数可断言为编译契约）。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
class ApiKeyRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter yields null`() {
        assertNull(ApiKeyRsqlFilterAdapter.parse(null))
        assertNull(ApiKeyRsqlFilterAdapter.parse("  "))
    }

    @Test
    fun `status and credential type compile to typed predicates`() {
        val sql = render(ApiKeyRsqlFilterAdapter.parse("status==1;credential_type=in=(PERSONAL_API_KEY)")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("credential_type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `last_used_at supports iso range`() {
        val sql = render(ApiKeyRsqlFilterAdapter.parse("last_used_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("last_used_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant and membership selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { ApiKeyRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { ApiKeyRsqlFilterAdapter.parse("membership_id==9") }
        assertThrows<ProblemException> { ApiKeyRsqlFilterAdapter.parse("created_by==9") }
    }

    @Test
    fun `name living in json content is not a selector`() {
        // name 存于 secret_metadata JSON 内容，不提供白名单/关键词（迁移放弃项，测试锁定）
        val ex = assertThrows<ProblemException> { ApiKeyRsqlFilterAdapter.parse("name==*prod*") }
        assertEquals("Unknown filter selector: name", ex.message)
        assertThrows<ProblemException> { ApiKeyRsqlFilterAdapter.parse("identifier==abc") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { ApiKeyRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { ApiKeyRsqlFilterAdapter.parse("status==abc") }.message
        )
        assertThrows<ProblemException> { ApiKeyRsqlFilterAdapter.parse("status_x==1") }
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = ApiKeyRsqlFilterAdapter.sort("last_used_at,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = ApiKeyRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase().contains("id"))
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { ApiKeyRsqlFilterAdapter.sort("secret_hash") }
        assertEquals("Unknown sort field: secret_hash", ex.message)
    }
}
