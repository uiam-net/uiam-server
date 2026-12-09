package net.uiam.agent.immunity

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.stereotype.Component
import java.time.Duration
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * 确定性异常行为滑动窗口监测器（ADR-7 自动免疫闭环；支持 Redis 集群滑窗 + 本地降级）。
 *
 * - 任意 1 次 `MANDATE_ARGS_MISMATCH`（疑似 Prompt Injection 劫持已审批参数）→ 立即触发高危 `HIGH` 熔断（SUSPEND + CAEP）；
 * - 5 分钟滑动窗口内累计 `DENY` / `BUDGET_EXCEEDED` 达 5 次 → 触发中风险 `MEDIUM`（自主度自动降级 + 告警 Owner）；
 * - 5 分钟滑动窗口内累计达 10 次 → 触发高危 `HIGH`（自动 `SUSPEND` 熔断 + CAEP 断流）。
 */
@Component
open class AgentAnomalyDetector(
    private val immunityService: AgentRiskImmunityService,
    private val redisTemplateProvider: ObjectProvider<StringRedisTemplate>? = null
) {
    private val logger = LoggerFactory.getLogger(AgentAnomalyDetector::class.java)
    private val windows = ConcurrentHashMap<String, MutableList<Long>>()

    companion object {
        private const val WINDOW_MS = 300_000L
        const val MEDIUM_THRESHOLD = 5
        const val HIGH_THRESHOLD = 10
    }

    open fun recordDecisionOutcome(
        tenantId: Long?,
        agentUuid: String?,
        decision: String,
        reason: String?
    ) {
        if (tenantId == null || agentUuid.isNullOrBlank()) return
        if (decision == "ALLOW" || decision == "CONSENT_REQUIRED" || decision == "APPROVAL_REQUIRED") return

        if (reason == "MANDATE_ARGS_MISMATCH") {
            triggerSafe(tenantId, agentUuid, "HIGH", "MANDATE_TAMPERING", "检测到 Mandate 参数篡改攻击，立即熔断")
            return
        }

        val count = recordSlidingDeny(tenantId, agentUuid)

        when {
            count == HIGH_THRESHOLD -> triggerSafe(
                tenantId, agentUuid, "HIGH", "REPEATED_POLICY_VIOLATION",
                "5 分钟内连续触发 $count 次策略拒绝/预算熔断，自动 SUSPEND"
            )
            count == MEDIUM_THRESHOLD -> triggerSafe(
                tenantId, agentUuid, "MEDIUM", "ELEVATED_DENY_SPIKE",
                "5 分钟内触发 $count 次策略拒绝/预算熔断，自动降级自主度"
            )
        }
    }

    private fun recordSlidingDeny(tenantId: Long, agentUuid: String): Int {
        val now = System.currentTimeMillis()
        val redis = runCatching { redisTemplateProvider?.ifAvailable }.getOrNull()
        if (redis != null) {
            val redisKey = "uiam:anomaly:deny:$tenantId:$agentUuid"
            val redisCount = runCatching {
                val zset = redis.opsForZSet()
                zset.removeRangeByScore(redisKey, Double.NEGATIVE_INFINITY, (now - WINDOW_MS).toDouble())
                zset.add(redisKey, "$now:${UUID.randomUUID()}", now.toDouble())
                redis.expire(redisKey, Duration.ofMillis(WINDOW_MS + 30_000L))
                zset.zCard(redisKey)?.toInt()
            }.getOrNull()
            if (redisCount != null) return redisCount
        }
        val key = "$tenantId:$agentUuid"
        val timestamps = windows.computeIfAbsent(key) { mutableListOf() }
        return synchronized(timestamps) {
            timestamps.removeIf { it < now - WINDOW_MS }
            timestamps.add(now)
            timestamps.size
        }
    }

    private fun triggerSafe(tenantId: Long, agentUuid: String, level: String, signal: String, reason: String) {
        runCatching {
            immunityService.intervene(
                tenantId,
                agentUuid,
                AgentRiskInterventionReq(riskLevel = level, signalType = signal, reason = reason)
            )
        }.onFailure {
            logger.warn("自动免疫干预执行失败 agent={} level={} err={}", agentUuid, level, it.message)
        }
    }
}
