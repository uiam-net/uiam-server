package net.uiam.audit.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 告警调查摘要提示词构造单测（纯函数）。
 */
class AlertInvestigationPromptBuilderTest {

    private val alert = AlertInvestigationPromptBuilder.AlertFacts(
        alertType = "brute_force",
        severity = "high",
        username = "alice",
        clientIp = "1.2.3.4",
        userAgent = "Mozilla/5.0",
        occurredAt = "2026-09-10T10:00:00+08:00",
        detail = "连续失败 5 次触发账户锁定",
        status = "open"
    )

    @Test
    fun `system prompt demands json output and neutral tone`() {
        assertTrue(AlertInvestigationPromptBuilder.SYSTEM_PROMPT.contains("JSON"))
        assertTrue(AlertInvestigationPromptBuilder.SYSTEM_PROMPT.contains("recommendations"))
        assertTrue(AlertInvestigationPromptBuilder.SYSTEM_PROMPT.contains("指控性推断"))
    }

    @Test
    fun `user prompt carries alert facts and attempt timeline`() {
        val prompt = AlertInvestigationPromptBuilder.buildUserPrompt(
            alert = alert,
            attempts = listOf(
                AlertInvestigationPromptBuilder.AttemptFacts(
                    attemptTime = "2026-09-10T09:59:00+08:00",
                    ipAddress = "1.2.3.4",
                    userAgent = "curl/8.0",
                    success = false,
                    failureReason = "密码不匹配",
                    tenantId = 42L
                )
            )
        )

        assertTrue(prompt.contains("brute_force"))
        assertTrue(prompt.contains("alice"))
        assertTrue(prompt.contains("1.2.3.4"))
        assertTrue(prompt.contains("连续失败 5 次触发账户锁定"))
        assertTrue(prompt.contains("2026-09-10T09:59:00+08:00"))
        assertTrue(prompt.contains("密码不匹配"))
    }

    @Test
    fun `timeline clamped to 20 attempts`() {
        val attempts = (1..30).map {
            AlertInvestigationPromptBuilder.AttemptFacts(
                attemptTime = "2026-09-10T09:00:${it.toString().padStart(2, '0')}+08:00",
                ipAddress = "ip-$it",
                userAgent = null,
                success = false,
                failureReason = null,
                tenantId = null
            )
        }

        val prompt = AlertInvestigationPromptBuilder.buildUserPrompt(alert, attempts)

        assertTrue(prompt.contains("ip-20"))
        assertTrue(!prompt.contains("ip-21"))
    }

    @Test
    fun `user agent and detail truncated`() {
        val longUa = "U".repeat(300)
        val longDetail = "D".repeat(1000)

        val prompt = AlertInvestigationPromptBuilder.buildUserPrompt(
            alert = alert.copy(userAgent = longUa, detail = longDetail),
            attempts = emptyList()
        )

        assertTrue(!prompt.contains(longUa))
        assertTrue(!prompt.contains(longDetail))
    }

    @Test
    fun `nullable facts render as json nulls`() {
        val prompt = AlertInvestigationPromptBuilder.buildUserPrompt(
            alert = alert.copy(username = null, clientIp = null, userAgent = null, detail = null),
            attempts = emptyList()
        )

        assertTrue(prompt.contains("null"))
    }

    @Test
    fun `attempt facts data class sanity`() {
        val a = AlertInvestigationPromptBuilder.AttemptFacts("t", null, null, false, null, null)
        val b = AlertInvestigationPromptBuilder.AttemptFacts("t", null, null, false, null, null)
        assertEquals(a, b)
    }
}
