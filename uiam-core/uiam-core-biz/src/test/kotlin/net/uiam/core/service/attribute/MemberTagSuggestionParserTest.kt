package net.uiam.core.service.attribute

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 员工标签建议解析器单测（纯函数，白名单映射语义）。
 */
class MemberTagSuggestionParserTest {

    private val allowed = mapOf(
        "field-1" to mapOf("后端" to "uuid-a", "前端" to "uuid-b", "算法" to "uuid-c"),
        "field-2" to mapOf("高" to "uuid-h", "中" to "uuid-m")
    )

    @Test
    fun `maps labels to option uuids via whitelist`() {
        val raw = """{"tags":[{"field_id":"field-1","values":["后端","算法"]}]}"""

        val result = MemberTagSuggestionParser.parse(raw, allowed)

        assertEquals(mapOf("field-1" to listOf("uuid-a", "uuid-c")), result)
    }

    @Test
    fun `drops unknown labels and unknown fields`() {
        val raw = """{"tags":[
            {"field_id":"field-1","values":["后端","不存在的选项"]},
            {"field_id":"field-x","values":["高"]}
        ]}"""

        val result = MemberTagSuggestionParser.parse(raw, allowed)

        assertEquals(mapOf("field-1" to listOf("uuid-a")), result)
    }

    @Test
    fun `deduplicates repeated labels and trims whitespace`() {
        val raw = """{"tags":[{"field_id":"field-2","values":[" 高 ","高","中"]}]}"""

        val result = MemberTagSuggestionParser.parse(raw, allowed)

        assertEquals(mapOf("field-2" to listOf("uuid-h", "uuid-m")), result)
    }

    @Test
    fun `tolerates markdown code fences`() {
        val raw = "```json\n{\"tags\":[{\"field_id\":\"field-1\",\"values\":[\"前端\"]}]}\n```"

        val result = MemberTagSuggestionParser.parse(raw, allowed)

        assertEquals(mapOf("field-1" to listOf("uuid-b")), result)
    }

    @Test
    fun `filters non-string values and skips empty suggestions`() {
        val raw = """{"tags":[
            {"field_id":"field-1","values":["前端",42,null]},
            {"field_id":"field-2","values":[]}
        ]}"""

        val result = MemberTagSuggestionParser.parse(raw, allowed)

        assertEquals(mapOf("field-1" to listOf("uuid-b")), result)
    }

    @Test
    fun `missing tags array throws`() {
        val ex = assertThrows(RuntimeException::class.java) {
            MemberTagSuggestionParser.parse("""{"result":[]}""", allowed)
        }
        assertTrue(ex.message!!.contains("tags"))
    }

    @Test
    fun `malformed json throws`() {
        assertThrows(RuntimeException::class.java) {
            MemberTagSuggestionParser.parse("这不是 JSON", allowed)
        }
    }

    @Test
    fun `empty suggestions yield empty map`() {
        val raw = """{"tags":[{"field_id":"field-1","values":["不存在"]}]}"""

        val result = MemberTagSuggestionParser.parse(raw, allowed)

        assertTrue(result.isEmpty())
    }
}
