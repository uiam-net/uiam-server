package net.uiam.authz.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 角色变更影响解析器单测（纯函数，白名单语义）。
 */
class RoleChangeImpactParserTest {

    @Test
    fun `parses impact summary and risk items`() {
        val raw = """{"impact_summary":"新增审计日志查看与报表导出，移除删除用户。","risk_items":["新增导出能力需确认合规"]}"""

        val result = RoleChangeImpactParser.parse(raw)

        assertTrue(result.impactSummary.contains("审计日志查看"))
        assertEquals(listOf("新增导出能力需确认合规"), result.riskItems)
    }

    @Test
    fun `tolerates markdown code fences`() {
        val raw = "```json\n{\"impact_summary\":\"说明\",\"risk_items\":[]}\n```"

        val result = RoleChangeImpactParser.parse(raw)

        assertEquals("说明", result.impactSummary)
        assertTrue(result.riskItems.isEmpty())
    }

    @Test
    fun `filters non-string blank and duplicate risk items and caps at five`() {
        val raw = """{"impact_summary":"摘要","risk_items":[
            "A"," A ","B",3,null,"","","C","D","E","F"
        ]}"""

        val result = RoleChangeImpactParser.parse(raw)

        assertEquals(listOf("A", "B", "C", "D", "E"), result.riskItems)
    }

    @Test
    fun `missing impact summary throws`() {
        assertThrows(RuntimeException::class.java) {
            RoleChangeImpactParser.parse("""{"risk_items":[]}""")
        }
    }

    @Test
    fun `blank impact summary throws`() {
        assertThrows(RuntimeException::class.java) {
            RoleChangeImpactParser.parse("""{"impact_summary":" ","risk_items":[]}""")
        }
    }

    @Test
    fun `malformed json throws`() {
        assertThrows(RuntimeException::class.java) {
            RoleChangeImpactParser.parse("这不是 JSON")
        }
    }
}
