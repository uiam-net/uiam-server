package net.uiam.audit.service.impl

import net.uiam.audit.service.LoginAttemptSnapshot
import net.uiam.authn.util.DeviceUtils
import java.time.OffsetDateTime

/**
 * 登录风险信号评估器（employee-risk-profiling P16）。
 *
 * 纯函数、确定性规则、可单测：输入本次事件 + 历史流水 + 离职窗口标记，
 * 输出命中信号、风险分（0-100）与等级。与市面上主流实现（Entra ID Protection、
 * Okta ITP）同构——**规则/ML 打分，不用 LLM 打分**（不可解释、易注入）。
 *
 * 边界说明：
 * - 地理位置信号（impossible travel）需要 IP 库，[LoginLocationResolver] 当前为
 *   Noop，故 v1 不评估；规则结构已为 geo 信号预留扩展位。
 * - 历史基线不足（窗口内成功登录 < [MIN_BASELINE_SIZE]）时不判 NEW_IP/
 *   UNFAMILIAR_DEVICE，避免新员工首次登录即误标。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
object RiskSignalEvaluator {

    /** 信号代码（与 [net.uiam.audit.domain.enums.MemberRiskLabelEnum] 对齐） */
    const val SIGNAL_NEW_IP = "NEW_IP"
    const val SIGNAL_UNFAMILIAR_DEVICE = "UNFAMILIAR_DEVICE"
    const val SIGNAL_OFF_HOURS_ACCESS = "OFF_HOURS_ACCESS"
    const val SIGNAL_MULTIPLE_FAILURES = "MULTIPLE_FAILURES"

    /** 离职窗口内分数加倍（对齐 Purview 离职模板的加权思想，克制版） */
    const val DEPARTURE_MULTIPLIER = 2

    /** 历史基线下限：窗口内成功登录少于该数时不判熟悉度类信号 */
    const val MIN_BASELINE_SIZE = 3

    /** 熟悉度回看窗口（天） */
    const val FAMILIARITY_WINDOW_DAYS = 30

    /** 失败连击判定阈值（次，15 分钟窗口） */
    const val FAILURE_THRESHOLD = 3

    /** 各信号权重（满分 100 封顶） */
    const val WEIGHT_NEW_IP = 20
    const val WEIGHT_UNFAMILIAR_DEVICE = 15
    const val WEIGHT_OFF_HOURS = 10
    const val WEIGHT_FAILURE_STREAK = 25

    data class SignalHit(
        val code: String,
        val weight: Int,
        val detail: String
    )

    data class EvaluationInput(
        /** 本次登录 IP */
        val clientIp: String?,
        /** 本次登录 User-Agent */
        val userAgent: String?,
        /** 事件时间 */
        val at: OffsetDateTime,
        /** 历史成功登录流水（应已过滤为：窗口内、早于本次事件） */
        val historySuccesses: List<LoginAttemptSnapshot>,
        /** 15 分钟窗口内失败次数 */
        val recentFailureCount: Long,
        /** 是否处于离职监控窗口 */
        val departing: Boolean
    )

    data class Evaluation(
        /** 0-100 风险分 */
        val score: Int,
        /** LOW/MEDIUM/HIGH/CRITICAL */
        val level: String,
        /** 命中信号 */
        val hits: List<SignalHit>,
        val departing: Boolean
    )

    fun evaluate(input: EvaluationInput): Evaluation {
        val hits = mutableListOf<SignalHit>()
        val baseline = input.historySuccesses.size >= MIN_BASELINE_SIZE

        // 规则 1：新 IP（基线足够且本次 IP 未在历史成功登录中出现过）
        val ip = input.clientIp?.takeIf { it.isNotBlank() }
        if (ip != null && baseline && input.historySuccesses.none { it.ipAddress == ip }) {
            hits += SignalHit(SIGNAL_NEW_IP, WEIGHT_NEW_IP, "登录 IP $ip 在近 ${FAMILIARITY_WINDOW_DAYS} 天成功记录中未出现")
        }

        // 规则 2：陌生设备（按设备类型+浏览器签名比对；类型与签名均未见才命中）
        val signature = deviceSignature(input.userAgent)
        if (signature != null && baseline) {
            val sameType = input.historySuccesses.any { deviceSignature(it.userAgent)?.first == signature.first }
            val sameSignature = input.historySuccesses.any { deviceSignature(it.userAgent) == signature }
            if (!sameType && !sameSignature) {
                hits += SignalHit(
                    SIGNAL_UNFAMILIAR_DEVICE, WEIGHT_UNFAMILIAR_DEVICE,
                    "设备签名 ${signature.second} 在近 ${FAMILIARITY_WINDOW_DAYS} 天成功记录中未出现"
                )
            }
        }

        // 规则 3：非工作时间（本地时段 22:00-06:00，与 PrivilegeEscalation 深夜口径一致）
        if (input.at.hour >= 22 || input.at.hour < 6) {
            hits += SignalHit(SIGNAL_OFF_HOURS_ACCESS, WEIGHT_OFF_HOURS, "登录发生在本地时段 22:00-06:00")
        }

        // 规则 4：失败连击（15 分钟窗口内 >= 阈值；线性权重，封顶 WEIGHT_FAILURE_STREAK）
        if (input.recentFailureCount >= FAILURE_THRESHOLD) {
            val weight = minOf(WEIGHT_FAILURE_STREAK, (input.recentFailureCount * 5).toInt())
            hits += SignalHit(SIGNAL_MULTIPLE_FAILURES, weight, "15 分钟内失败登录 ${input.recentFailureCount} 次")
        }

        var score = hits.sumOf { it.weight }
        if (input.departing && score > 0) {
            score *= DEPARTURE_MULTIPLIER
        }
        score = score.coerceAtMost(100)
        return Evaluation(score = score, level = levelFor(score), hits = hits, departing = input.departing)
    }

    /** 分数 → 等级（与 RiskLevelEnum code 对齐，大写） */
    fun levelFor(score: Int): String = when {
        score >= 85 -> "CRITICAL"
        score >= 60 -> "HIGH"
        score >= 30 -> "MEDIUM"
        else -> "LOW"
    }

    /**
     * 设备熟悉度签名：设备类型 + 浏览器名。设备名含 OS 版本号（随系统更新漂移），
     * 不进签名；浏览器升级换大版本也不改名字，稳定。
     */
    fun deviceSignature(userAgent: String?): Pair<String, String>? {
        if (userAgent.isNullOrBlank()) {
            return null
        }
        val info = DeviceUtils.parseDevice(userAgent)
        val browser = DeviceUtils.parseBrowser(userAgent) ?: "unknown"
        return info.deviceType to "${info.deviceType}|$browser"
    }
}
