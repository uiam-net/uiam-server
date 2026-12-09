package net.uiam.agent.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AgentToolDescriptionResultParserTest {

    @Test
    fun `should parse valid items within allowed names`() {
        val raw = """{"items":[{"name":"weather","description":"查询城市天气"},{"name":"mail","description":"发送邮件"}]}"""
        val result = AgentToolDescriptionResultParser.parse(raw, allowedNames = setOf("weather", "mail"))
        assertEquals("查询城市天气", result["weather"])
        assertEquals(2, result.size)
    }

    @Test
    fun `should drop unknown name blank and duplicates first-wins`() {
        val raw = """
            {"items":[
              {"name":"weather","description":"第一条"},
              {"name":"weather","description":"第二条"},
              {"name":"unknown","description":"不在白名单"},
              {"name":"mail","description":"   "}
            ]}
        """.trimIndent()
        val result = AgentToolDescriptionResultParser.parse(raw, allowedNames = setOf("weather", "mail"))
        assertEquals(mapOf("weather" to "第一条"), result)
    }

    @Test
    fun `should tolerate markdown fenced json`() {
        val raw = "```json\n{\"items\":[{\"name\":\"weather\",\"description\":\"查天气\"}]}\n```"
        val result = AgentToolDescriptionResultParser.parse(raw, allowedNames = setOf("weather"))
        assertTrue(result.containsKey("weather"))
    }

    @Test
    fun `should throw on malformed json`() {
        assertThrows(RuntimeException::class.java) {
            AgentToolDescriptionResultParser.parse("not-json", allowedNames = setOf("weather"))
        }
    }
}
