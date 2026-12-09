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
 * /admv1/agents 的 RSQL 适配器测试（统一查询标准）。
 *
 * 白名单裁定（裁决 R4）：只含登记行自有列 lifecycle_status/agent_code/
 * external_agent_system/aic_status/created_at/updated_at；owner.* 关联过滤
 * 延后 P8；内部 Long 列（tenant_id/application_id/template_id/owner_*_id）
 * 一律不可经查询语言表达。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
class AgentRsqlFilterAdapterTest {

    private fun render(condition: Condition): String =
        DSL.using(SQLDialect.POSTGRES).renderInlined(condition).lowercase()

    @Test
    fun `blank filter and keyword yield null`() {
        assertNull(AgentRsqlFilterAdapter.parse(null))
        assertNull(AgentRsqlFilterAdapter.parse("  "))
        assertNull(AgentRsqlFilterAdapter.keyword(null))
        assertNull(AgentRsqlFilterAdapter.keyword(" "))
    }

    @Test
    fun `lifecycle_status supports closed ops and agent_code supports contains`() {
        val sql = render(
            AgentRsqlFilterAdapter.parse("lifecycle_status=in=(ACTIVE,SUSPENDED);agent_code==*bot*")!!
        )
        assertTrue(sql.contains("lifecycle_status"), sql)
        assertTrue(sql.contains("in"), sql)
        assertTrue(sql.contains("agent_code"), sql)
        assertTrue(sql.contains("like"), sql)
    }

    @Test
    fun `aic_status and external_agent_system and external_agent_id are selectable`() {
        val sql = render(
            AgentRsqlFilterAdapter.parse("aic_status==REGISTERED;external_agent_system==lexcorp;external_agent_id==ext-1")!!
        )
        assertTrue(sql.contains("aic_status"), sql)
        assertTrue(sql.contains("external_agent_system"), sql)
        assertTrue(sql.contains("external_agent_id"), sql)
    }

    @Test
    fun `internal long columns are not selectable`() {
        // tenant_id / application_id / template_id / owner_*_id 是内部 Long 列，
        // 不允许通过查询语言表达；owner 关联过滤（owner.*）延后 P8（裁决 R4）
        listOf(
            "tenant_id==1",
            "application_id==42",
            "template_id==42",
            "owner_team_id==5",
            "owner_user_id==6",
            "owner.user.uuid==abc",
            "owner.team.uuid==abc"
        ).forEach { filter ->
            assertThrows<ProblemException>("filter=$filter 应被拒绝") {
                AgentRsqlFilterAdapter.parse(filter)
            }
        }
    }

    @Test
    fun `keyword matches agent_code and display_name with or semantics`() {
        val sql = render(AgentRsqlFilterAdapter.keyword("bot")!!)
        assertTrue(sql.contains("agent_code"), sql)
        assertTrue(sql.contains("display_name"), sql)
        assertTrue(sql.contains(" or "), sql)
    }

    @Test
    fun `sort whitelist and default fallback`() {
        val sorted = AgentRsqlFilterAdapter.sort("agent_code,-created_at")
        assertEquals(2, sorted.size)

        val blank = AgentRsqlFilterAdapter.sort("")
        assertEquals(AgentRsqlFilterAdapter.DEFAULT_SORT, blank)

        assertThrows<ProblemException> {
            AgentRsqlFilterAdapter.sort("deleted_at")
        }
        assertThrows<ProblemException> {
            AgentRsqlFilterAdapter.sort("owner_team_id")
        }
    }
}
