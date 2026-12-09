package net.uiam.audit.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 告警调查摘要解析器单测（纯函数，白名单语义）。
 */
class AlertInvestigationParserTest {

    @Test
    fun `parses summary and recommendations`() {
        val raw = """{"summary":"5 分钟内连续 5 次密码错误触发锁定。","recommendations":["核实来源 IP","联系用户确认"]}"""

        val result = AlertInvestigationParser.parse(raw)

        assertEquals("5 分钟内连续 5 次密码错误触发锁定。", result.summary)
        assertEquals(listOf("核实来源 IP", "联系用户确认"), result.recommendations)
    }

    @Test
    fun `tolerates markdown code fences`() {
        val raw = "```json\n{\"summary\":\"摘要\",\"recommendations\":[]}\n```"

        val result = AlertInvestigationParser.parse(raw)

        assertEquals("摘要", result.summary)
        assertTrue(result.recommendations.isEmpty())
    }

    @Test
    fun `filters non-string blank and duplicate recommendations and caps at five`() {
        val raw = """{"summary":"摘要","recommendations":[
            "建议A"," 建议A ","建议B",42,null,"","","建议C","建议D","建议E","建议F"
        ]}"""

        val result = AlertInvestigationParser.parse(raw)

        assertEquals(listOf("建议A", "建议B", "建议C", "建议D", "建议E"), result.recommendations)
    }

    @Test
    fun `missing summary throws`() {
        assertThrows(RuntimeException::class.java) {
            AlertInvestigationParser.parse("""{"recommendations":["x"]}""")
        }
    }

    @Test
    fun `blank summary throws`() {
        assertThrows(RuntimeException::class.java) {
            AlertInvestigationParser.parse("""{"summary":"   ","recommendations":[]}""")
        }
    }

    @Test
    fun `missing recommendations tolerated as empty`() {
        val result = AlertInvestigationParser.parse("""{"summary":"只有摘要"}""")

        assertEquals("只有摘要", result.summary)
        assertTrue(result.recommendations.isEmpty())
    }

    @Test
    fun `malformed json throws`() {
        assertThrows(RuntimeException::class.java) {
            AlertInvestigationParser.parse("这不是 JSON")
        }
    }
}
