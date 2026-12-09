package net.uiam.authz.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authz.domain.entity.PermissionEntity

/**
 * 权限集推荐提示词/解析器单测（纯函数，白名单钳制语义）。
 */
class PermissionRecommendationParserTest {

    private val validCodes = setOf("audit:log:read", "audit:log:export", "user:read", "tenant:config:update")

    @Test
    fun `parses summary and picks`() {
        val raw = """
            {"summary":"推荐 2 项审计权限","recommendations":[
              {"code":"audit:log:read","reason":"满足查看审计数据需求"},
              {"code":"audit:log:export","reason":"满足导出需求"}
            ]}
        """.trimIndent()

        val result = PermissionRecommendationParser.parse(raw, validCodes)

        assertEquals("推荐 2 项审计权限", result.summary)
        assertEquals(2, result.recommendations.size)
        assertEquals("audit:log:read", result.recommendations[0].code)
        assertEquals("满足查看审计数据需求", result.recommendations[0].reason)
    }

    @Test
    fun `tolerates markdown code fences`() {
        val raw = "```json\n{\"summary\":\"无匹配\",\"recommendations\":[]}\n```"

        val result = PermissionRecommendationParser.parse(raw, validCodes)

        assertEquals("无匹配", result.summary)
        assertTrue(result.recommendations.isEmpty())
    }

    @Test
    fun `drops codes outside catalog whitelist`() {
        val raw = """{"summary":"推荐","recommendations":[
            {"code":"user:read","reason":"r1"},
            {"code":"DROP_TABLE","reason":"r2"},
            {"code":"audit:log:read","reason":"r3"}
        ]}"""

        val result = PermissionRecommendationParser.parse(raw, validCodes)

        assertEquals(listOf("user:read", "audit:log:read"), result.recommendations.map { it.code })
    }

    @Test
    fun `drops items with blank code or reason and dedupes`() {
        val raw = """{"summary":"推荐","recommendations":[
            {"code":"user:read","reason":"  "},
            {"code":"","reason":"r"},
            {"code":"user:read","reason":"r1"},
            {"code":"user:read","reason":"r1-dup"}
        ]}"""

        val result = PermissionRecommendationParser.parse(raw, validCodes)

        assertEquals(1, result.recommendations.size)
        assertEquals("r1", result.recommendations[0].reason)
    }

    @Test
    fun `caps recommendations at thirty`() {
        val codes = (1..40).map { "perm:$it" }
        val codesWithUserRead = validCodes + codes.toSet()
        val picks = codes.joinToString(",") { """{"code":"$it","reason":"r$it"}""" }
        val raw = """{"summary":"推荐","recommendations":[$picks]}"""

        val result = PermissionRecommendationParser.parse(raw, codesWithUserRead)

        assertEquals(PermissionRecommendationParser.MAX_ITEMS, result.recommendations.size)
    }

    @Test
    fun `throws on missing summary or invalid json`() {
        assertThrows(RuntimeException::class.java) {
            PermissionRecommendationParser.parse("""{"recommendations":[]}""", validCodes)
        }
        assertThrows(RuntimeException::class.java) {
            PermissionRecommendationParser.parse("抱歉我不明白", validCodes)
        }
    }

    @Test
    fun `user prompt embeds requirement and catalog facts`() {
        val catalog = listOf(
            PermissionEntity(
                uuid = "p-1",
                code = "audit:log:read",
                name = "审计日志查看",
                type = "api",
                category = "AUDIT",
                description = "查看租户审计日志列表与详情"
            )
        )

        val prompt = PermissionRecommendationPromptBuilder.buildUserPrompt("运营要看审计数据", catalog)

        assertTrue(prompt.contains("运营要看审计数据"))
        assertTrue(prompt.contains("audit:log:read"))
        assertTrue(prompt.contains("审计日志查看"))
        assertTrue(prompt.contains("查看租户审计日志列表与详情"))
    }

    @Test
    fun `catalog description truncated in prompt`() {
        val catalog = listOf(
            PermissionEntity(
                uuid = "p-1",
                code = "long:desc",
                name = "长描述权限",
                type = "api",
                category = "OTHER",
                description = "长".repeat(200)
            )
        )

        val prompt = PermissionRecommendationPromptBuilder.buildUserPrompt("需求", catalog)

        assertTrue(prompt.contains("长".repeat(PermissionRecommendationPromptBuilder.DESCRIPTION_SNIPPET_LENGTH)))
    }

    @Test
    fun `system prompt forbids invented codes and requires json`() {
        val prompt = PermissionRecommendationPromptBuilder.SYSTEM_PROMPT

        assertTrue(prompt.contains("精确一致"))
        assertTrue(prompt.contains("JSON"))
        assertTrue(prompt.contains("空数组"))
    }
}
