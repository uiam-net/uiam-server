package net.uiam.audit.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 安全摘要解析器单测（纯函数，白名单语义）。
 */
class SecurityDigestParserTest {

    @Test
    fun `parses digest and focus items`() {
        val raw = """{"digest":"窗口内共 3 条告警，2 条未处置。","focus_items":["处置 high 告警","关注 1.2.3.4"]}"""

        val result = SecurityDigestParser.parse(raw)

        assertTrue(result.digest.contains("3 条告警"))
        assertEquals(listOf("处置 high 告警", "关注 1.2.3.4"), result.focusItems)
    }

    @Test
    fun `tolerates markdown code fences`() {
        val raw = "```json\n{\"digest\":\"平静一周\",\"focus_items\":[]}\n```"

        val result = SecurityDigestParser.parse(raw)

        assertEquals("平静一周", result.digest)
        assertTrue(result.focusItems.isEmpty())
    }

    @Test
    fun `filters non-string blank and duplicate focus items and caps at five`() {
        val raw = """{"digest":"摘要","focus_items":[
            "A"," A ","B",7,null,"","","C","D","E","F"
        ]}"""

        val result = SecurityDigestParser.parse(raw)

        assertEquals(listOf("A", "B", "C", "D", "E"), result.focusItems)
    }

    @Test
    fun `missing digest throws`() {
        assertThrows(RuntimeException::class.java) {
            SecurityDigestParser.parse("""{"focus_items":[]}""")
        }
    }

    @Test
    fun `blank digest throws`() {
        assertThrows(RuntimeException::class.java) {
            SecurityDigestParser.parse("""{"digest":"  ","focus_items":[]}""")
        }
    }

    @Test
    fun `malformed json throws`() {
        assertThrows(RuntimeException::class.java) {
            SecurityDigestParser.parse("这不是 JSON")
        }
    }
}
