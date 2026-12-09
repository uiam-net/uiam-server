package net.uiam.agent.search

import org.jooq.Condition
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * /admv1/agent-identities 的 RSQL 适配器测试（统一查询标准）。
 *
 * 断言只针对 condition 渲染片段；keyword 的 OR 语义用 `" or "` 计数法证伪。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
class AgentIdentityRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(AgentIdentityRsqlFilterAdapter.parse(null))
        assertNull(AgentIdentityRsqlFilterAdapter.parse("  "))
        assertNull(AgentIdentityRsqlFilterAdapter.keyword(null))
        assertNull(AgentIdentityRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `aic supports contains and aic_status supports closed ops`() {
        val sql = render(
            AgentIdentityRsqlFilterAdapter.parse("aic==*34C2*;aic_status=in=(REGISTERED,SUSPENDED)")!!
        )
        assertTrue(sql.contains("aic"), sql)
        assertTrue(sql.contains("like"), sql)
        assertTrue(sql.contains("in"), sql)
    }

    @Test
    fun `internal long columns are not selectable`() {
        // tenant_id / application_id 是内部 Long 列，不允许通过查询语言表达
        assertThrows<ProblemException> {
            AgentIdentityRsqlFilterAdapter.parse("tenant_id==1")
        }
        assertThrows<ProblemException> {
            AgentIdentityRsqlFilterAdapter.parse("application_id==42")
        }
    }

    @Test
    fun `keyword matches aic and issuer with or semantics`() {
        val sql = render(AgentIdentityRsqlFilterAdapter.keyword("34c2")!!)
        assertTrue(sql.contains(" or "), sql)
    }

    @Test
    fun `sort whitelist and default fallback`() {
        val sorted = AgentIdentityRsqlFilterAdapter.sort("aic,-created_at")
        assertEquals(2, sorted.size)

        val blank = AgentIdentityRsqlFilterAdapter.sort("")
        assertEquals(AgentIdentityRsqlFilterAdapter.DEFAULT_SORT, blank)

        assertThrows<ProblemException> {
            AgentIdentityRsqlFilterAdapter.sort("deleted_at")
        }
    }
}
