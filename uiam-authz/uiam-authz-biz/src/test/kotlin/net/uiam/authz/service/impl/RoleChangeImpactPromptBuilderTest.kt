package net.uiam.authz.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 角色变更影响提示词构造单测（纯函数）。
 */
class RoleChangeImpactPromptBuilderTest {

    private val facts = RoleChangeImpactPromptBuilder.ChangeFacts(
        roleCode = "finance_viewer",
        roleName = "财务查看",
        holderCount = 12,
        added = listOf(
            RoleChangeImpactPromptBuilder.PermissionFact("audit:log:read", "审计日志查看"),
            RoleChangeImpactPromptBuilder.PermissionFact("report:export", "报表导出")
        ),
        removed = listOf(RoleChangeImpactPromptBuilder.PermissionFact("user:delete", "删除用户"))
    )

    @Test
    fun `system prompt demands evidence only and json output`() {
        assertTrue(RoleChangeImpactPromptBuilder.SYSTEM_PROMPT.contains("JSON"))
        assertTrue(RoleChangeImpactPromptBuilder.SYSTEM_PROMPT.contains("只描述给定清单中可见的差异"))
        assertTrue(RoleChangeImpactPromptBuilder.SYSTEM_PROMPT.contains("risk_items"))
    }

    @Test
    fun `user prompt carries role holders and diff facts`() {
        val prompt = RoleChangeImpactPromptBuilder.buildUserPrompt(facts)

        assertTrue(prompt.contains("finance_viewer"))
        assertTrue(prompt.contains("\"holder_count\":12"))
        assertTrue(prompt.contains("audit:log:read"))
        assertTrue(prompt.contains("审计日志查看"))
        assertTrue(prompt.contains("user:delete"))
    }

    @Test
    fun `empty diff sides render empty arrays`() {
        val prompt = RoleChangeImpactPromptBuilder.buildUserPrompt(
            facts.copy(added = emptyList(), removed = emptyList())
        )

        assertTrue(prompt.contains("[]"))
    }

    @Test
    fun `facts data class sanity`() {
        val a = RoleChangeImpactPromptBuilder.PermissionFact("c", "n")
        val b = RoleChangeImpactPromptBuilder.PermissionFact("c", "n")
        assertEquals(a, b)
    }
}
