package net.uiam.authz.engine.budget

import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.stereotype.Service
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import java.math.BigDecimal
import java.time.Duration
import java.time.LocalDate
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * 行为预算护栏（ADR-4）：频次（rate_limit）+ 单任务上限（per_run_limit）+ 经济/日累计预算（spend_limit / daily_quota）。
 *
 * 优先使用 Redis（ZSET 滑动窗口 + HASH 原子计数）；无 Redis Bean 时自动降级本地内存存储。
 * 支持硬超限熔断（BUDGET_EXCEEDED）与软超限转人审（APPROVAL_REQUIRED）。
 */
@Service
open class BehaviorBudgetService(
    redisProvider: ObjectProvider<StringRedisTemplate>? = null
) {
    private val redis: StringRedisTemplate? = runCatching { redisProvider?.ifAvailable }.getOrNull()

    private val localRateWindows = ConcurrentHashMap<String, MutableList<Long>>()
    private val localCounters = ConcurrentHashMap<String, LocalCounter>()

    private data class LocalCounter(
        val count: AtomicLong = AtomicLong(0),
        val amountCents: AtomicLong = AtomicLong(0)
    )

    open fun evaluateAndConsume(
        request: AuthorizationRequest,
        resolvedModel: AuthzModelTypeEnum
    ): AuthorizationDecision? {
        val budgets = extractBudgets(request) ?: return null
        val tenantId = request.tenantId ?: 0L
        val agentKey = request.agent["agent_id"]?.toString()?.takeIf { it.isNotBlank() }
            ?: request.subject.userId?.toString()
            ?: "anonymous"
        val toolKey = request.agent["tool_name"]?.toString()?.takeIf { it.isNotBlank() } ?: request.action
        val bizRef = (request.environment["biz_ref"]
            ?: request.delegation["biz_ref"]
            ?: request.actionArgs["biz_ref"])?.toString()?.takeIf { it.isNotBlank() }
        val amountCents = extractAmountCents(request.actionArgs["amount"])

        val rateCfg = asMap(budgets["rate_limit"])
        val perRunCfg = asMap(budgets["per_run_limit"])
        val dailyCfg = asMap(budgets["daily_quota"])
        val spendCfg = asMap(budgets["spend_limit"])

        // 1. 频次检查（滑动窗口）
        if (rateCfg != null) {
            val maxRequests = asLong(rateCfg["max_requests"])
            val windowSeconds = (asLong(rateCfg["window_seconds"]) ?: 60L).coerceAtLeast(1L)
            val softLimit = asLong(rateCfg["soft_limit"])
            if (maxRequests != null && maxRequests > 0) {
                val rateKey = "uiam:budget:rate:$tenantId:$agentKey:$toolKey"
                val current = countRateWindow(rateKey, windowSeconds)
                if (current + 1 > maxRequests) {
                    return AuthorizationDecision.budgetExceeded(
                        model = resolvedModel,
                        reason = "触发行为频次护栏上限（$current/$maxRequests，窗口 ${windowSeconds}s）",
                        reasonCode = "RATE_LIMIT_EXCEEDED",
                        remediationData = mapOf(
                            "budget_type" to "rate_limit",
                            "limit" to maxRequests,
                            "current" to current,
                            "retry_after_seconds" to windowSeconds
                        )
                    )
                }
                if (softLimit != null && softLimit > 0 && current + 1 > softLimit) {
                    return AuthorizationDecision.requireApproval(
                        model = resolvedModel,
                        reason = "触发行为频次软上限（${current + 1}/$softLimit），需人工确认",
                        reasonCode = "BUDGET_SOFT_LIMIT_APPROVAL_REQUIRED",
                        remediationData = mapOf("budget_type" to "rate_limit", "soft_limit" to softLimit)
                    )
                }
            }
        }

        // 2. 单任务上限检查（按 biz_ref）
        if (perRunCfg != null && bizRef != null) {
            val runKey = "uiam:budget:run:$tenantId:$bizRef"
            val current = readCounter(runKey)
            val maxReq = asLong(perRunCfg["max_requests"])
            val softReq = asLong(perRunCfg["soft_requests"])
            if (maxReq != null && maxReq > 0 && current.first + 1 > maxReq) {
                return AuthorizationDecision.budgetExceeded(
                    model = resolvedModel,
                    reason = "触发单任务调用次数上限（${current.first}/$maxReq，biz_ref=$bizRef）",
                    reasonCode = "PER_RUN_LIMIT_EXCEEDED",
                    remediationData = mapOf("budget_type" to "per_run_limit", "biz_ref" to bizRef, "limit" to maxReq)
                )
            }
            if (softReq != null && softReq > 0 && current.first + 1 > softReq) {
                return AuthorizationDecision.requireApproval(
                    model = resolvedModel,
                    reason = "触发单任务调用次数软上限（${current.first + 1}/$softReq，biz_ref=$bizRef），需人工确认",
                    reasonCode = "BUDGET_SOFT_LIMIT_APPROVAL_REQUIRED",
                    remediationData = mapOf("budget_type" to "per_run_limit", "biz_ref" to bizRef, "soft_limit" to softReq)
                )
            }
            val maxAmountCents = extractAmountCents(perRunCfg["max_amount"])
            val softAmountCents = extractAmountCents(perRunCfg["soft_amount"])
            if (maxAmountCents > 0 && current.second + amountCents > maxAmountCents) {
                return AuthorizationDecision.budgetExceeded(
                    model = resolvedModel,
                    reason = "触发单任务金额上限（biz_ref=$bizRef）",
                    reasonCode = "PER_RUN_LIMIT_EXCEEDED",
                    remediationData = mapOf("budget_type" to "per_run_limit", "biz_ref" to bizRef)
                )
            }
            if (softAmountCents > 0 && current.second + amountCents > softAmountCents) {
                return AuthorizationDecision.requireApproval(
                    model = resolvedModel,
                    reason = "触发单任务金额软上限（biz_ref=$bizRef），需人工确认",
                    reasonCode = "BUDGET_SOFT_LIMIT_APPROVAL_REQUIRED",
                    remediationData = mapOf("budget_type" to "per_run_limit", "biz_ref" to bizRef)
                )
            }
        }

        // 3. 日累计/经济预算检查（daily_quota 与 spend_limit 独立生效，同时配置不互相覆盖）
        val dailyKey = "uiam:budget:daily:$tenantId:$agentKey:${LocalDate.now()}"
        if (dailyCfg != null || spendCfg != null) {
            val current = readCounter(dailyKey)
            if (dailyCfg != null) {
                val maxReq = asLong(dailyCfg["max_requests"])
                val softReq = asLong(dailyCfg["soft_requests"])
                if (maxReq != null && maxReq > 0 && current.first + 1 > maxReq) {
                    return AuthorizationDecision.budgetExceeded(
                        model = resolvedModel,
                        reason = "触发日累计调用配额上限（${current.first}/$maxReq）",
                        reasonCode = "DAILY_QUOTA_EXCEEDED",
                        remediationData = mapOf("budget_type" to "daily_quota", "limit" to maxReq)
                    )
                }
                if (softReq != null && softReq > 0 && current.first + 1 > softReq) {
                    return AuthorizationDecision.requireApproval(
                        model = resolvedModel,
                        reason = "触发日累计调用配额软上限（${current.first + 1}/$softReq），需人工审批",
                        reasonCode = "BUDGET_SOFT_LIMIT_APPROVAL_REQUIRED",
                        remediationData = mapOf("budget_type" to "daily_quota", "soft_limit" to softReq)
                    )
                }
            }
            val effectiveMaxAmount = listOfNotNull(
                dailyCfg?.let { extractAmountCents(it["max_amount"]).takeIf { v -> v > 0 } },
                spendCfg?.let { extractAmountCents(it["max_amount"]).takeIf { v -> v > 0 } }
            ).minOrNull() ?: 0L
            val effectiveSoftAmount = listOfNotNull(
                dailyCfg?.let { extractAmountCents(it["soft_amount"]).takeIf { v -> v > 0 } },
                spendCfg?.let { extractAmountCents(it["soft_amount"]).takeIf { v -> v > 0 } }
            ).minOrNull() ?: 0L
            if (effectiveMaxAmount > 0 && current.second + amountCents > effectiveMaxAmount) {
                return AuthorizationDecision.budgetExceeded(
                    model = resolvedModel,
                    reason = "触发日累计经济预算上限（spend_limit）",
                    reasonCode = "SPEND_LIMIT_EXCEEDED",
                    remediationData = mapOf("budget_type" to "spend_limit")
                )
            }
            if (effectiveSoftAmount > 0 && current.second + amountCents > effectiveSoftAmount) {
                return AuthorizationDecision.requireApproval(
                    model = resolvedModel,
                    reason = "触发日累计经济预算软上限，需人工审批",
                    reasonCode = "BUDGET_SOFT_LIMIT_APPROVAL_REQUIRED",
                    remediationData = mapOf("budget_type" to "spend_limit")
                )
            }
        }

        // 全部校验通过：记录本次消费
        if (rateCfg != null) {
            val windowSeconds = (asLong(rateCfg["window_seconds"]) ?: 60L).coerceAtLeast(1L)
            recordRateWindow("uiam:budget:rate:$tenantId:$agentKey:$toolKey", windowSeconds)
        }
        if (perRunCfg != null && bizRef != null) {
            incrementCounter("uiam:budget:run:$tenantId:$bizRef", amountCents, Duration.ofHours(24))
        }
        if (dailyCfg != null || spendCfg != null) {
            incrementCounter(dailyKey, amountCents, Duration.ofHours(48))
        }
        return null
    }

    private fun countRateWindow(key: String, windowSeconds: Long): Long {
        val nowMs = System.currentTimeMillis()
        val cutoffMs = nowMs - windowSeconds * 1000L
        if (redis != null) {
            val zset = redis.opsForZSet()
            zset.removeRangeByScore(key, Double.NEGATIVE_INFINITY, cutoffMs.toDouble())
            return zset.zCard(key) ?: 0L
        }
        val list = localRateWindows.computeIfAbsent(key) { mutableListOf() }
        synchronized(list) {
            list.removeIf { it <= cutoffMs }
            return list.size.toLong()
        }
    }

    private fun recordRateWindow(key: String, windowSeconds: Long) {
        val nowMs = System.currentTimeMillis()
        if (redis != null) {
            redis.opsForZSet().add(key, "$nowMs-${UUID.randomUUID()}", nowMs.toDouble())
            redis.expire(key, Duration.ofSeconds(windowSeconds + 5))
            return
        }
        val list = localRateWindows.computeIfAbsent(key) { mutableListOf() }
        synchronized(list) {
            list.add(nowMs)
        }
    }

    private fun readCounter(key: String): Pair<Long, Long> {
        if (redis != null) {
            val hash = redis.opsForHash<String, String>()
            val count = hash.get(key, "count")?.toLongOrNull() ?: 0L
            val cents = hash.get(key, "amount_cents")?.toLongOrNull() ?: 0L
            return count to cents
        }
        val c = localCounters[key] ?: return 0L to 0L
        return c.count.get() to c.amountCents.get()
    }

    private fun incrementCounter(key: String, amountCents: Long, ttl: Duration) {
        if (redis != null) {
            val hash = redis.opsForHash<String, String>()
            hash.increment(key, "count", 1L)
            if (amountCents > 0L) {
                hash.increment(key, "amount_cents", amountCents)
            }
            redis.expire(key, ttl)
            return
        }
        val c = localCounters.computeIfAbsent(key) { LocalCounter() }
        c.count.incrementAndGet()
        if (amountCents > 0L) {
            c.amountCents.addAndGet(amountCents)
        }
    }

    private fun extractBudgets(request: AuthorizationRequest): Map<String, Any?>? =
        asMap(request.agent["budgets"]) ?: asMap(request.environment["budgets"])

    @Suppress("UNCHECKED_CAST")
    private fun asMap(raw: Any?): Map<String, Any?>? = raw as? Map<String, Any?>

    private fun asLong(raw: Any?): Long? = when (raw) {
        is Number -> raw.toLong()
        is String -> raw.trim().toLongOrNull()
        else -> null
    }

    private fun extractAmountCents(raw: Any?): Long = when (raw) {
        is BigDecimal -> raw.multiply(BigDecimal(100)).toLong()
        is Number -> BigDecimal.valueOf(raw.toDouble()).multiply(BigDecimal(100)).toLong()
        is String -> raw.trim().toBigDecimalOrNull()?.multiply(BigDecimal(100))?.toLong() ?: 0L
        else -> 0L
    }
}
