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
 * /admv1/spaces 的 RSQL 适配器测试（统一查询标准）。
 */
class SpaceRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(SpaceRsqlFilterAdapter.parse(null))
        assertNull(SpaceRsqlFilterAdapter.parse("  "))
        assertNull(SpaceRsqlFilterAdapter.keyword(null))
        assertNull(SpaceRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `type mode tier closed ops compile to typed predicates`() {
        val sql = render(
            SpaceRsqlFilterAdapter.parse("type==project;mode=in=(eiam,ciam);tier!=resource")!!
        )
        assertTrue(sql.contains("type"), sql)
        assertTrue(sql.contains("mode"), sql)
        assertTrue(sql.contains("in"), sql)
        assertTrue(sql.contains("tier"), sql)
    }

    @Test
    fun `name and code support contains`() {
        val sql = render(SpaceRsqlFilterAdapter.parse("name==*研发*")!!)
        assertTrue(sql.contains("name"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `status short and is_suspended bool compile`() {
        val sql = render(SpaceRsqlFilterAdapter.parse("status==1;is_suspended==false")!!)
        assertTrue(sql.contains("status"), sql)
        assertTrue(sql.contains("is_suspended"), sql)
    }

    @Test
    fun `created_at supports iso range`() {
        val sql = render(SpaceRsqlFilterAdapter.parse("created_at=ge=2026-01-01T00:00:00")!!)
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains(">="), sql)
    }

    @Test
    fun `tenant and space selectors are not whitelisted`() {
        val ex = assertThrows<ProblemException> { SpaceRsqlFilterAdapter.parse("tenant_id==1") }
        assertEquals("Unknown filter selector: tenant_id", ex.message)
        assertThrows<ProblemException> { SpaceRsqlFilterAdapter.parse("space_id==0") }
    }

    @Test
    fun `invalid input surfaces acme error messages`() {
        assertEquals(
            "Invalid RSQL filter syntax",
            assertThrows<ProblemException> { SpaceRsqlFilterAdapter.parse("broken==") }.message
        )
        assertEquals(
            "status expects a numeric value",
            assertThrows<ProblemException> { SpaceRsqlFilterAdapter.parse("status==active") }.message
        )
        assertEquals(
            "is_suspended expects a boolean value",
            assertThrows<ProblemException> { SpaceRsqlFilterAdapter.parse("is_suspended==yes") }.message
        )
        assertEquals(
            "type supports == != =in= =out= only, got: =ge=",
            assertThrows<ProblemException> { SpaceRsqlFilterAdapter.parse("type=ge=project") }.message
        )
        checkNotNull(SpaceRsqlFilterAdapter.parse("type==project,mode==eiam")) { "跨字段 OR（R3 全子集）应编译为条件" }
    }

    @Test
    fun `keyword ors over code and name`() {
        val sql = render(SpaceRsqlFilterAdapter.keyword("main")!!)
        assertTrue(sql.contains(" or "), sql)
        assertTrue(sql.contains("code"), sql)
        assertTrue(sql.contains("name"), sql)
    }

    @Test
    fun `sort whitelist maps to typed sort fields`() {
        val fields: List<SortField<*>> = SpaceRsqlFilterAdapter.sort("name,-created_at")
        assertEquals(2, fields.size)
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[0]).contains("asc"))
        assertTrue(DSL.using(SQLDialect.POSTGRES).render(fields[1]).contains("desc"))
    }

    @Test
    fun `blank sort falls back to created_at desc`() {
        val fields = SpaceRsqlFilterAdapter.sort(null)
        assertEquals(1, fields.size)
        val sql = DSL.using(SQLDialect.POSTGRES).render(fields[0]).lowercase()
        assertTrue(sql.contains("created_at"), sql)
        assertTrue(sql.contains("desc"), sql)
    }

    @Test
    fun `unknown sort field is rejected`() {
        val ex = assertThrows<ProblemException> { SpaceRsqlFilterAdapter.sort("settings") }
        assertEquals("Unknown sort field: settings", ex.message)
    }
}
