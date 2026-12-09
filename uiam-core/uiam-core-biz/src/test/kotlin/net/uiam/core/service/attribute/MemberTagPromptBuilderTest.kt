package net.uiam.core.service.attribute

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 员工标签建议提示词构造单测（纯函数）。
 */
class MemberTagPromptBuilderTest {

    @Test
    fun `system prompt demands json only output and option-only selection`() {
        assertTrue(MemberTagPromptBuilder.SYSTEM_PROMPT.contains("JSON"))
        assertTrue(MemberTagPromptBuilder.SYSTEM_PROMPT.contains("field_id"))
        assertTrue(MemberTagPromptBuilder.SYSTEM_PROMPT.contains("禁止发明新标签"))
    }

    @Test
    fun `user prompt contains profile current tags and taxonomy`() {
        val prompt = MemberTagPromptBuilder.buildUserPrompt(
            profile = mapOf("用户名" to "zhangsan", "显示名" to "张三", "部门路径" to "总部/研发部"),
            taxonomy = listOf(
                MemberTagPromptBuilder.FieldSpec("field-uuid-1", "技术方向", listOf("后端", "前端", "算法"))
            ),
            currentTags = mapOf("技术方向" to "后端")
        )

        assertTrue(prompt.contains("zhangsan"))
        assertTrue(prompt.contains("总部/研发部"))
        assertTrue(prompt.contains("field-uuid-1"))
        assertTrue(prompt.contains("技术方向"))
        assertTrue(prompt.contains("后端"))
        assertTrue(prompt.contains("前端"))
    }

    @Test
    fun `taxonomy clamped to 25 fields and 25 options per field`() {
        val fields = (1..30).map {
            MemberTagPromptBuilder.FieldSpec("f$it", "字段$it", (1..40).map { o -> "选项$o" })
        }

        val prompt = MemberTagPromptBuilder.buildUserPrompt(
            profile = mapOf("用户名" to "u"),
            taxonomy = fields,
            currentTags = emptyMap()
        )

        assertTrue(prompt.contains("\"f25\""))
        assertTrue(!prompt.contains("\"f26\""))
        assertTrue(prompt.contains("\"选项25\""))
        assertTrue(!prompt.contains("\"选项26\""))
    }

    @Test
    fun `current tags serialized value capped at 500 chars`() {
        val current = (1..100).associate { "标签字段$it" to "一个比较长的当前标签值内容$it" }

        val prompt = MemberTagPromptBuilder.buildUserPrompt(
            profile = mapOf("用户名" to "u"),
            taxonomy = emptyList(),
            currentTags = current
        )

        val currentJsonLine = prompt.substringAfter("## 当前标签")
            .substringBefore("## 候选标签字段")
            .lineSequence()
            .firstOrNull { it.trimStart().startsWith("{") }
        assertTrue(currentJsonLine != null && currentJsonLine.length <= 500)
    }

    @Test
    fun `empty taxonomy and tags render empty json containers`() {
        val prompt = MemberTagPromptBuilder.buildUserPrompt(
            profile = mapOf("用户名" to "u"),
            taxonomy = emptyList(),
            currentTags = emptyMap()
        )

        assertTrue(prompt.contains("{}"))
        assertTrue(prompt.contains("[]"))
    }

    @Test
    fun `spec equals helper sanity`() {
        val a = MemberTagPromptBuilder.FieldSpec("f", "n", listOf("a"))
        val b = MemberTagPromptBuilder.FieldSpec("f", "n", listOf("a"))
        assertEquals(a, b)
    }
}
