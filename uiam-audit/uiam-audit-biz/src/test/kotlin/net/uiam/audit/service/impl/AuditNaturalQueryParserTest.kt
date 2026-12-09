package net.uiam.audit.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum

/**
 * 审计自然语言查询参数解析器单测（纯函数，钳制规则全量覆盖）。
 */
class AuditNaturalQueryParserTest {

    @Test
    fun `parses full spec from valid json`() {
        val raw = """
            {"audit_type":"AUTHENTICATION","action":"LOGIN_FAILED","result":"FAILURE",
             "module":"user","keyword":"张三","username":"zhangsan","hours_back":48,"limit":30}
        """.trimIndent()

        val spec = AuditNaturalQueryParser.parse(raw)

        assertEquals(AuditTypeEnum.AUTHENTICATION, spec.auditType)
        assertEquals(AuditActionEnum.LOGIN_FAILED, spec.action)
        assertEquals("FAILURE", spec.result)
        assertEquals("user", spec.module)
        assertEquals("张三", spec.keyword)
        assertEquals("zhangsan", spec.username)
        assertEquals(48, spec.hoursBack)
        assertEquals(30, spec.limit)
    }

    @Test
    fun `tolerates markdown code fences`() {
        val raw = "```json\n{\"hours_back\":72}\n```"

        val spec = AuditNaturalQueryParser.parse(raw)

        assertEquals(72, spec.hoursBack)
        assertNull(spec.auditType)
    }

    @Test
    fun `drops unknown enum values instead of failing`() {
        val raw = """{"audit_type":"NOT_A_TYPE","action":"DROP_TABLE","result":"MAYBE"}"""

        val spec = AuditNaturalQueryParser.parse(raw)

        assertNull(spec.auditType)
        assertNull(spec.action)
        assertNull(spec.result)
    }

    @Test
    fun `accepts enum values case-insensitively`() {
        val raw = """{"audit_type":"authentication","action":"login_failed","result":"failure"}"""

        val spec = AuditNaturalQueryParser.parse(raw)

        assertEquals(AuditTypeEnum.AUTHENTICATION, spec.auditType)
        assertEquals(AuditActionEnum.LOGIN_FAILED, spec.action)
        assertEquals("FAILURE", spec.result)
    }

    @Test
    fun `clamps hours back and limit to bounds`() {
        val raw = """{"hours_back":99999,"limit":100000}"""

        val spec = AuditNaturalQueryParser.parse(raw)

        assertEquals(AuditNaturalQueryParser.MAX_HOURS_BACK, spec.hoursBack)
        assertEquals(AuditNaturalQueryParser.MAX_LIMIT, spec.limit)
    }

    @Test
    fun `uses defaults for missing or garbage numbers`() {
        val raw = """{"hours_back":"soon","limit":-5}"""

        val spec = AuditNaturalQueryParser.parse(raw)

        assertEquals(AuditNaturalQueryParser.DEFAULT_HOURS_BACK, spec.hoursBack)
        assertEquals(AuditNaturalQueryParser.MIN_LIMIT, spec.limit)
    }

    @Test
    fun `trims and truncates oversized strings`() {
        val raw = """{"module":"${"m".repeat(200)}","keyword":"${"k".repeat(300)}","username":"${"u".repeat(200)}"}"""

        val spec = AuditNaturalQueryParser.parse(raw)

        assertEquals(64, spec.module?.length)
        assertEquals(128, spec.keyword?.length)
        assertEquals(64, spec.username?.length)
    }

    @Test
    fun `ignores unknown keys entirely`() {
        val raw = """{"tenant_code":"other-tenant","order_by":"id","select":"request_body","keyword":"x"}"""

        val spec = AuditNaturalQueryParser.parse(raw)

        assertNull(spec.module)
        assertEquals("x", spec.keyword)
    }

    @Test
    fun `throws on non-json output`() {
        assertThrows(RuntimeException::class.java) { AuditNaturalQueryParser.parse("抱歉，我无法回答") }
    }

    @Test
    fun `throws on json array output`() {
        assertThrows(RuntimeException::class.java) { AuditNaturalQueryParser.parse("[]") }
    }

    @Test
    fun `system prompt enumerates live enum codes`() {
        val prompt = AuditNaturalQueryPromptBuilder.SYSTEM_PROMPT

        assertTrue(prompt.contains("LOGIN_FAILED"))
        assertTrue(prompt.contains("TENANT_MISMATCH"))
        assertTrue(prompt.contains("JSON"))
    }

    @Test
    fun `user prompt carries current time and question`() {
        val prompt = AuditNaturalQueryPromptBuilder.buildUserPrompt("昨天谁登录失败很多次？", "2026-09-10T10:00:00+08:00")

        assertTrue(prompt.contains("2026-09-10T10:00:00+08:00"))
        assertTrue(prompt.contains("昨天谁登录失败很多次？"))
    }
}
