package net.uiam.audit.service

import java.time.OffsetDateTime
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import net.uiam.audit.service.impl.RuleRiskScorer

/**
 * [RuleRiskScorer] 单测：规则评分器对 [RiskScorer] SPI 的实现与映射
 * （risk-scorer-spi：RiskSignalEvaluator 纯函数包装为权威评分器）。
 *
 * @author UIAM Team
 * @since 2026-09-21
 */
@DisplayName("规则风险评分器（SPI 实现）")
class RuleRiskScorerTest {

    private fun now(): OffsetDateTime = OffsetDateTime.now().withNano(0)

    private fun input(clientIp: String, at: OffsetDateTime) = RiskScoreInput(
        tenantId = 1L,
        membershipId = 100L,
        clientIp = clientIp,
        userAgent = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
        at = at,
        historySuccesses = (1..5).map {
            LoginAttemptSnapshot(
                success = true, ipAddress = "10.0.0.1",
                userAgent = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
                deviceFingerprint = null, attemptTime = at.minusDays(1)
            )
        },
        recentFailureCount = 0,
        departing = false,
    )

    @Test
    fun `SPI 元数据 - 标识 RULE 且为权威评分器`() {
        val scorer = RuleRiskScorer()

        assertEquals("RULE", scorer.id)
        assertTrue(scorer.authoritative)
    }

    @Test
    fun `新IP场景 - 与规则评估器同分同信号`() {
        val scorer = RuleRiskScorer()

        val score = scorer.score(input("2.2.2.2", now().withHour(14)))

        assertEquals(20, score.score)
        assertEquals("LOW", score.level)
        assertEquals(listOf("NEW_IP"), score.hits.map { it.code })
        assertTrue(!score.departing)
    }
}
