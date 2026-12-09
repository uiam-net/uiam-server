package net.uiam.audit.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.audit.domain.enums.IdentityQueryIntentEnum
import net.uiam.audit.domain.enums.MemberRiskLabelEnum

/**
 * 身份域自然语言查询参数解析器单测（纯函数，钳制规则全量覆盖）。
 */
class IdentityNaturalQueryParserTest {

    @Test
    fun `parses full spec from valid json`() {
        val raw = """
            {"intent":"RISK_LABEL_MEMBERS","keyword":"财务",
             "days":90,"label_code":"DEPARTING","limit":30}
        """.trimIndent()

        val spec = IdentityNaturalQueryParser.parse(raw)

        assertEquals(IdentityQueryIntentEnum.RISK_LABEL_MEMBERS, spec.intent)
        assertEquals("财务", spec.keyword)
        assertEquals(90, spec.days)
        assertEquals(MemberRiskLabelEnum.DEPARTING, spec.labelCode)
        assertEquals(30, spec.limit)
    }

    @Test
    fun `tolerates markdown code fences`() {
        val raw = "```json\n{\"intent\":\"dormant_members\",\"days\":90}\n```"

        val spec = IdentityNaturalQueryParser.parse(raw)

        assertEquals(IdentityQueryIntentEnum.DORMANT_MEMBERS, spec.intent)
        assertEquals(90, spec.days)
    }

    @Test
    fun `drops unknown intent and label instead of failing`() {
        val raw = """{"intent":"DROP_ALL_MEMBERS","label_code":"EMOTION_LOW","days":60}"""

        val spec = IdentityNaturalQueryParser.parse(raw)

        assertNull(spec.intent)
        assertNull(spec.labelCode)
        assertEquals(60, spec.days)
    }

    @Test
    fun `accepts enum values case-insensitively`() {
        val raw = """{"intent":"role_holders","label_code":"departing"}"""

        val spec = IdentityNaturalQueryParser.parse(raw)

        assertEquals(IdentityQueryIntentEnum.ROLE_HOLDERS, spec.intent)
        assertEquals(MemberRiskLabelEnum.DEPARTING, spec.labelCode)
    }

    @Test
    fun `clamps days and limit to bounds`() {
        val low = IdentityNaturalQueryParser.parse("""{"days":0,"limit":0}""")
        assertEquals(IdentityNaturalQueryParser.MIN_DAYS, low.days)
        assertEquals(IdentityNaturalQueryParser.MIN_LIMIT, low.limit)

        val high = IdentityNaturalQueryParser.parse("""{"days":100000,"limit":100000}""")
        assertEquals(IdentityNaturalQueryParser.MAX_DAYS, high.days)
        assertEquals(IdentityNaturalQueryParser.MAX_LIMIT, high.limit)

        val defaults = IdentityNaturalQueryParser.parse("{}")
        assertEquals(IdentityNaturalQueryParser.DEFAULT_DAYS, defaults.days)
        assertEquals(IdentityNaturalQueryParser.DEFAULT_LIMIT, defaults.limit)
    }

    @Test
    fun `sanitizes like wildcards and escape from keyword`() {
        val spec = IdentityNaturalQueryParser.parse("""{"intent":"ROLE_HOLDERS","keyword":"财%务_资\\金"}""")

        assertEquals("财务资金", spec.keyword)
    }

    @Test
    fun `drops keyword that is only wildcards`() {
        val spec = IdentityNaturalQueryParser.parse("""{"intent":"ROLE_HOLDERS","keyword":"%_%"}""")

        assertNull(spec.keyword)
    }

    @Test
    fun `truncates overlong keyword`() {
        val longKeyword = "长".repeat(100)

        val spec = IdentityNaturalQueryParser.parse("""{"intent":"ROLE_HOLDERS","keyword":"$longKeyword"}""")

        assertEquals(IdentityNaturalQueryParser.MAX_KEYWORD_LENGTH, spec.keyword?.length)
    }

    @Test
    fun `ignores unknown keys`() {
        val raw = """{"intent":"ROLE_HOLDERS","tenant_id":"other-tenant","sort":"id","keyword":"财务"}"""

        val spec = IdentityNaturalQueryParser.parse(raw)

        assertEquals(IdentityQueryIntentEnum.ROLE_HOLDERS, spec.intent)
        assertEquals("财务", spec.keyword)
    }

    @Test
    fun `rejects structurally invalid output`() {
        assertThrows(RuntimeException::class.java) {
            IdentityNaturalQueryParser.parse("这不是 JSON")
        }
        assertTrue(
            IdentityNaturalQueryPromptBuilder.SYSTEM_PROMPT.contains("JSON"),
            "system prompt 必须含 JSON 字样以满足 json mode 要求"
        )
    }
}
