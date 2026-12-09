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
 * /admv1/applications 的 RSQL 适配器测试（统一查询标准）。
 *
 * 断言只针对 condition 渲染片段（无 SELECT 列清单恒真问题）；
 * keyword 的 OR 语义用 `" or "` 计数法证伪。
 *
 * @author UIAM Team
 * @since 2026-08-29
 */
class ApplicationRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(ApplicationRsqlFilterAdapter.parse(null))
        assertNull(ApplicationRsqlFilterAdapter.parse("  "))
        assertNull(ApplicationRsqlFilterAdapter.keyword(null))
        assertNull(ApplicationRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `status and type compile to typed predicates`() {
        val sql = render(ApplicationRsqlFilterAdapter.parse("status==1;type=in=(SPA,Native)")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("type"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `client id supports contains`() {
        val sql = render(ApplicationRsqlFilterAdapter.parse("client_id==*login*")!!)
        assertTrue(sql.contains("client_id"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `is_third_party accepts boolean literal`() {
        val sql = render(ApplicationRsqlFilterAdapter.parse("is_third_party==true")!!)
        assertTrue(sql.contains("is_third_party"), sql)
        assertEquals(
            "is_third_party expects a boolean value",
            assertThrows<ProblemException> { ApplicationRsqlFilterAdapter.parse("is_third_party==yes") }.message
        )
    }

    @Test
    fun `created_at supports iso range`() {
        val sql = render(ApplicationRsqlFilterAdapter.parse("created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant selector is not whitelisted`() {
        val ex = assertThrows<ProblemException> { ApplicationRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { ApplicationRsqlFilterAdapter.parse("space_id==1") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { ApplicationRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { ApplicationRsqlFilterAdapter.parse("status==abc") }.message
        )
        checkNotNull(ApplicationRsqlFilterAdapter.parse("status==1,name==x")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over name and client id exactly once`() {
        val sql = render(ApplicationRsqlFilterAdapter.keyword("demo")!!)
        assertEquals(1, sql.split(" or ").size - 1, "expected exactly one OR between 2 fields; sql=$sql")
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("client_id"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = ApplicationRsqlFilterAdapter.sort("name,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to default order`() {
        val fields = ApplicationRsqlFilterAdapter.sort(null)
        assertEquals(2, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).lowercase().contains("id"))
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { ApplicationRsqlFilterAdapter.sort("client_secret_encrypted") }
        assertEquals("Unknown sort field: client_secret_encrypted", ex.message)
    }
}
