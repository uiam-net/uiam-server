package net.uiam.audit.service

import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import net.uiam.audit.service.impl.RiskSignalEvaluator
import net.uiam.audit.service.LoginAttemptSnapshot
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * [RiskSignalEvaluator] 纯函数单测（employee-risk-profiling P16）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@DisplayName("登录风险信号评估器")
class RiskSignalEvaluatorTest {

    private val familiarUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0"
    private val familiarIp = "10.0.0.1"

    private fun snapshot(ip: String? = familiarIp, ua: String? = familiarUa) = LoginAttemptSnapshot(
        success = true, ipAddress = ip, userAgent = ua, deviceFingerprint = null,
        attemptTime = OffsetDateTime.of(2026, 9, 1, 10, 0, 0, 0, ZoneOffset.UTC)
    )

    private fun input(
        ip: String? = familiarIp,
        ua: String? = familiarUa,
        hour: Int = 10,
        history: List<LoginAttemptSnapshot> = (1..5).map { snapshot() },
        failures: Long = 0,
        departing: Boolean = false
    ): RiskSignalEvaluator.EvaluationInput = RiskSignalEvaluator.EvaluationInput(
        clientIp = ip,
        userAgent = ua,
        at = OffsetDateTime.of(2026, 9, 11, hour, 30, 0, 0, ZoneOffset.UTC),
        historySuccesses = history,
        recentFailureCount = failures,
        departing = departing
    )

    private fun RiskSignalEvaluator.Evaluation.hitCodes(): Set<String> = hits.map { it.code }.toSet()

    @Test
    fun `无信号时零分 LOW`() {
        val evaluation = RiskSignalEvaluator.evaluate(input())
        assertTrue(evaluation.hits.isEmpty())
        assertEquals(0, evaluation.score)
        assertEquals("LOW", evaluation.level)
    }

    @Test
    fun `历史基线不足时不判新IP与陌生设备（新员工首登不误标）`() {
        val evaluation = RiskSignalEvaluator.evaluate(
            input(ip = "2.2.2.2", ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1", history = (1..2).map { snapshot() })
        )
        assertFalse(RiskSignalEvaluator.SIGNAL_NEW_IP in evaluation.hitCodes())
        assertFalse(RiskSignalEvaluator.SIGNAL_UNFAMILIAR_DEVICE in evaluation.hitCodes())
        assertEquals(0, evaluation.score)
    }

    @Test
    fun `新IP命中计 20 分`() {
        val evaluation = RiskSignalEvaluator.evaluate(input(ip = "2.2.2.2"))
        assertEquals(setOf(RiskSignalEvaluator.SIGNAL_NEW_IP), evaluation.hitCodes())
        assertEquals(20, evaluation.score)
        assertEquals("LOW", evaluation.level)
    }

    @Test
    fun `设备类型与签名均未见才命中陌生设备`() {
        // 手机 UA：类型（mobile）与签名均不在 desktop 基线中 → 命中
        val mobileUa = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1"
        val hit = RiskSignalEvaluator.evaluate(input(ua = mobileUa))
        assertTrue(RiskSignalEvaluator.SIGNAL_UNFAMILIAR_DEVICE in hit.hitCodes())

        // 同为 desktop 但换了浏览器：类型见过、签名未见 → 不命中（克制口径）
        val otherBrowser = familiarUa.replace("Chrome/120.0.0.0", "Firefox/121.0")
        val miss = RiskSignalEvaluator.evaluate(input(ua = otherBrowser))
        assertFalse(RiskSignalEvaluator.SIGNAL_UNFAMILIAR_DEVICE in miss.hitCodes())
    }

    @Test
    fun `非工作时间命中计 10 分`() {
        val evaluation = RiskSignalEvaluator.evaluate(input(hour = 23))
        assertEquals(setOf(RiskSignalEvaluator.SIGNAL_OFF_HOURS_ACCESS), evaluation.hitCodes())
        assertEquals(10, evaluation.score)
    }

    @Test
    fun `失败连击线性权重并封顶`() {
        val three = RiskSignalEvaluator.evaluate(input(failures = 3))
        assertEquals(15, three.score)

        val capped = RiskSignalEvaluator.evaluate(input(failures = 10))
        assertEquals(25, capped.score)
        assertEquals(RiskSignalEvaluator.SIGNAL_MULTIPLE_FAILURES, capped.hits.single().code)
    }

    @Test
    fun `组合信号升到 MEDIUM`() {
        val evaluation = RiskSignalEvaluator.evaluate(
            input(ip = "2.2.2.2", hour = 23)
        )
        assertEquals(20 + 10, evaluation.score)
        assertEquals("MEDIUM", evaluation.level)
    }

    @Test
    fun `离职窗口内行为分加倍`() {
        val evaluation = RiskSignalEvaluator.evaluate(input(ip = "2.2.2.2", departing = true))
        assertEquals(40, evaluation.score)
        assertEquals("MEDIUM", evaluation.level)
        assertTrue(evaluation.departing)
    }

    @Test
    fun `分数封顶 100 并升 CRITICAL`() {
        val evaluation = RiskSignalEvaluator.evaluate(
            input(
                ip = "2.2.2.2",
                ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1",
                hour = 23,
                failures = 10,
                departing = true
            )
        )
        assertEquals(100, evaluation.score)
        assertEquals("CRITICAL", evaluation.level)
    }

    @Test
    fun `等级阈值边界`() {
        assertEquals("LOW", RiskSignalEvaluator.levelFor(0))
        assertEquals("LOW", RiskSignalEvaluator.levelFor(29))
        assertEquals("MEDIUM", RiskSignalEvaluator.levelFor(30))
        assertEquals("HIGH", RiskSignalEvaluator.levelFor(60))
        assertEquals("CRITICAL", RiskSignalEvaluator.levelFor(85))
    }

    @Test
    fun `设备签名对 OS 版本漂移稳定`() {
        val win10 = RiskSignalEvaluator.deviceSignature("Mozilla/5.0 (Windows NT 10.0) Chrome/120.0")
        val win11 = RiskSignalEvaluator.deviceSignature("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/121.0")
        assertEquals(win10, win11)
        assertEquals("desktop", win10?.first)
        assertNull(RiskSignalEvaluator.deviceSignature(null))
        assertNull(RiskSignalEvaluator.deviceSignature("  "))
    }
}
