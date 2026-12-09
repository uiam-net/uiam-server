package net.uiam.audit.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 安全摘要提示词构造单测（纯函数）。
 */
class SecurityDigestPromptBuilderTest {

    private val facts = SecurityDigestPromptBuilder.DigestFacts(
        windowDays = 7,
        alertsTotal = 3,
        alertsOpen = 2,
        alertsBySeverity = mapOf("critical" to 0, "high" to 2, "medium" to 1, "low" to 0),
        failedLogins = 42,
        recentAlerts = listOf(
            SecurityDigestPromptBuilder.RecentAlertFact(
                alertType = "brute_force",
                severity = "high",
                username = "alice",
                clientIp = "1.2.3.4",
                occurredAt = "2026-09-10T10:00+08:00",
                status = "open"
            )
        )
    )

    @Test
    fun `system prompt forbids inventing numbers and demands json`() {
        assertTrue(SecurityDigestPromptBuilder.SYSTEM_PROMPT.contains("JSON"))
        assertTrue(SecurityDigestPromptBuilder.SYSTEM_PROMPT.contains("禁止编造或推算新数字"))
        assertTrue(SecurityDigestPromptBuilder.SYSTEM_PROMPT.contains("focus_items"))
    }

    @Test
    fun `user prompt carries stats and recent alerts`() {
        val prompt = SecurityDigestPromptBuilder.buildUserPrompt(facts)

        assertTrue(prompt.contains("\"alerts_total\":3"))
        assertTrue(prompt.contains("\"failed_logins\":42"))
        assertTrue(prompt.contains("brute_force"))
        assertTrue(prompt.contains("alice"))
        assertTrue(prompt.contains("7 天"))
    }

    @Test
    fun `recent alerts clamped to five`() {
        val many = (1..8).map {
            SecurityDigestPromptBuilder.RecentAlertFact(
                alertType = "type-$it",
                severity = "low",
                username = null,
                clientIp = null,
                occurredAt = "2026-09-10T0$it:00+08:00",
                status = "open"
            )
        }

        val prompt = SecurityDigestPromptBuilder.buildUserPrompt(facts.copy(recentAlerts = many))

        assertTrue(prompt.contains("type-5"))
        assertTrue(!prompt.contains("type-6"))
    }

    @Test
    fun `empty window renders zero facts`() {
        val prompt = SecurityDigestPromptBuilder.buildUserPrompt(
            facts.copy(alertsTotal = 0, alertsOpen = 0, failedLogins = 0, recentAlerts = emptyList())
        )

        assertTrue(prompt.contains("\"alerts_total\":0"))
        assertTrue(prompt.contains("[]"))
    }

    @Test
    fun `facts data class sanity`() {
        val a = SecurityDigestPromptBuilder.RecentAlertFact("t", "high", null, null, "o", "open")
        val b = SecurityDigestPromptBuilder.RecentAlertFact("t", "high", null, null, "o", "open")
        assertEquals(a, b)
    }
}
