package net.uiam.authz.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 角色瘦身 LLM 输出解析测试（role-mining S6）。
 *
 * 钉死钳制：围栏剥离、summary 非空、角色白名单、按角色权限白名单、
 * verdict 非法回退 KEEP、去重与数量上限。
 */
class RoleSlimmingParserTest {

    private val validRoles = setOf("finance_admin", "viewer")
    private val rolePerms = mapOf(
        "finance_admin" to setOf("tenant:role:create", "tenant:audit:view"),
        "viewer" to setOf("tenant:user:list"),
    )

    @Test
    fun `parses fenced json and clamps references to matrix`() {
        val raw = """
            ```json
            {"summary":"两个角色需要治理",
             "recommendations":[
               {"role_code":"finance_admin","verdict":"TRIM","unused_codes":["tenant:role:create","编造的:权限"],
                "borderline_codes":["tenant:audit:view"],"rationale":"创建角色从未被持有者使用"},
               {"role_code":"编造角色","verdict":"TRIM","unused_codes":[],"borderline_codes":[],"rationale":"不在矩阵内"},
               {"role_code":"viewer","verdict":"TRIM","unused_codes":["tenant:audit:view"],
                "borderline_codes":[],"rationale":"跨角色引用应被丢弃"},
               {"role_code":"viewer","verdict":"KEEP","unused_codes":[],"borderline_codes":[],"rationale":"无未使用权限"}
             ]}
            ```
        """.trimIndent()

        val parsed = RoleSlimmingParser.parse(raw, validRoles, rolePerms)

        assertEquals("两个角色需要治理", parsed.summary)
        assertEquals(2, parsed.recommendations.size, "编造角色丢弃 + viewer 去重后剩 2")
        val finance = parsed.recommendations.first()
        assertEquals("TRIM", finance.verdict)
        assertEquals(listOf("tenant:role:create"), finance.unusedCodes, "矩阵外引用应丢弃")
        assertEquals(listOf("tenant:audit:view"), finance.borderlineCodes)
        val viewer = parsed.recommendations.last()
        assertEquals("KEEP", viewer.verdict, "无未使用权限的 viewer 保留")
        assertTrue(viewer.unusedCodes.isEmpty())
    }

    @Test
    fun `invalid verdict falls back to keep`() {
        val raw = """
            {"summary":"s","recommendations":[
              {"role_code":"viewer","verdict":"DELETE_ALL","unused_codes":[],"borderline_codes":[],"rationale":"r"}]}
        """.trimIndent()

        val parsed = RoleSlimmingParser.parse(raw, validRoles, rolePerms)

        assertEquals("KEEP", parsed.recommendations.single().verdict)
    }

    @Test
    fun `missing summary or malformed json throws for retry`() {
        val noSummary = """{"recommendations":[]}"""
        assertThrows(RuntimeException::class.java) { RoleSlimmingParser.parse(noSummary, validRoles, rolePerms) }
        assertThrows(RuntimeException::class.java) {
            RoleSlimmingParser.parse("not json at all", validRoles, rolePerms)
        }
    }

    @Test
    fun `recommendations deduped by role and capped`() {
        val manyRoles = (1..35).associate { "role_$it" to setOf("perm_$it") }
        val items = (1..40).joinToString(",") { i ->
            """{"role_code":"role_$i","verdict":"TRIM","unused_codes":["perm_$i"],"borderline_codes":[],"rationale":"r$i"}"""
        }
        val raw = """{"summary":"s","recommendations":[$items]}"""

        val parsed = RoleSlimmingParser.parse(raw, manyRoles.keys, manyRoles)

        assertEquals(RoleSlimmingParser.MAX_RECOMMENDATIONS, parsed.recommendations.size, "超帽截断到 30")
        assertTrue(parsed.recommendations.all { it.roleCode != "role_40" }, "第 31 条起应被截断")
    }

    @Test
    fun `duplicate roles deduped keeping first`() {
        val raw = """
            {"summary":"s","recommendations":[
              {"role_code":"viewer","verdict":"TRIM","unused_codes":["tenant:user:list"],"borderline_codes":[],"rationale":"first"},
              {"role_code":"viewer","verdict":"KEEP","unused_codes":[],"borderline_codes":[],"rationale":"second"}]}
        """.trimIndent()

        val parsed = RoleSlimmingParser.parse(raw, validRoles, rolePerms)

        assertEquals(1, parsed.recommendations.size)
        assertEquals("first", parsed.recommendations.single().rationale)
    }
}
