package net.uiam.audit.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.audit.domain.resp.SecurityDigestResp
import net.uiam.audit.repository.SecurityAlertRepository
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.time.OffsetDateTime

/**
 * 租户安全摘要服务（security-digest P5，只读不落库）。
 *
 * 时间窗聚合告警（级别/状态分组 + 最近告警）与失败登录计数 → LLM 生成叙事摘要与关注项。
 * 确定性计数原样回传，与叙述同屏可互相校验；服务零写入。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Service
open class SecurityDigestService(
    private val alertRepository: SecurityAlertRepository,
    private val loginAttemptService: ILoginAttemptService,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(SecurityDigestService::class.java)

    open fun generate(days: Int?): SecurityDigestResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val tenantId = RequestContext.requireTenantId()
        val windowDays = (days ?: DEFAULT_DAYS).coerceIn(MIN_DAYS, MAX_DAYS)
        val since = OffsetDateTime.now().minusDays(windowDays.toLong())

        val bySeverity = alertRepository.countBySeveritySince(tenantId, since)
        val byStatus = alertRepository.countByStatusSince(tenantId, since)
        val recentAlerts = alertRepository.listRecentSince(tenantId, since, MAX_RECENT_ALERTS)
        val failedLogins = loginAttemptService.countFailedAttemptsByTenantSince(tenantId, since)

        val userPrompt = SecurityDigestPromptBuilder.buildUserPrompt(
            SecurityDigestPromptBuilder.DigestFacts(
                windowDays = windowDays,
                alertsTotal = bySeverity.values.sum(),
                alertsOpen = byStatus["open"] ?: 0,
                alertsBySeverity = bySeverity,
                failedLogins = failedLogins.toInt(),
                recentAlerts = recentAlerts.map {
                    SecurityDigestPromptBuilder.RecentAlertFact(
                        alertType = it.alertType.orEmpty(),
                        severity = it.severity,
                        username = it.username,
                        clientIp = it.clientIp,
                        occurredAt = it.occurredAt?.toString().orEmpty(),
                        status = it.status
                    )
                }
            )
        )

        val narrative = completeWithRetry(userPrompt)
        logger.info(
            "安全摘要生成完成: tenantId={}, windowDays={}, alertsTotal={}, failedLogins={}",
            tenantId, windowDays, bySeverity.values.sum(), failedLogins
        )
        return SecurityDigestResp(
            windowDays = windowDays,
            generatedAt = OffsetDateTime.now().toString(),
            digest = narrative.digest,
            focusItems = narrative.focusItems,
            alertsTotal = bySeverity.values.sum(),
            alertsOpen = byStatus["open"] ?: 0,
            failedLogins = failedLogins.toInt(),
            alertsCritical = bySeverity["critical"] ?: 0,
            alertsHigh = bySeverity["high"] ?: 0,
            alertsMedium = bySeverity["medium"] ?: 0,
            alertsLow = bySeverity["low"] ?: 0,
            disclaimer = DISCLAIMER,
            status = STATUS_GENERATED
        )
    }

    private fun completeWithRetry(userPrompt: String): SecurityDigestParser.DigestNarrative {
        try {
            return generate(userPrompt)
        } catch (first: Exception) {
            logger.info("安全摘要生成失败，重试 1 次: {}", first.message)
            try {
                return generate(userPrompt)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "安全摘要生成失败: ${second.message}")
            }
        }
    }

    private fun generate(userPrompt: String): SecurityDigestParser.DigestNarrative {
        val response = llmChatClient.complete(
            LlmChatRequest(system = SecurityDigestPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return SecurityDigestParser.parse(response.content)
    }

    companion object {
        const val DEFAULT_DAYS = 7
        const val MIN_DAYS = 1
        const val MAX_DAYS = 90
        const val MAX_RECENT_ALERTS = 5

        const val DISCLAIMER = "本摘要由 AI 依据系统统计生成，数字以 metrics 为准，仅供巡检参考"

        const val STATUS_GENERATED = "GENERATED"
    }
}
