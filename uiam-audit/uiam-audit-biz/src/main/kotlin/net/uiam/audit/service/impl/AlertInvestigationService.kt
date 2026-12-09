package net.uiam.audit.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.audit.domain.resp.AlertInvestigationResp
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * 告警 LLM 调查摘要服务（risk-alert-investigation P4，只读不落库）。
 *
 * 装配告警元数据 + 该标识最近登录尝试流水 → LLM 生成调查摘要与处置建议。
 * 处置仍走既有 handle 端点；本服务零写入。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Service
open class AlertInvestigationService(
    private val securityAlertService: SecurityAlertServiceImpl,
    private val loginAttemptService: ILoginAttemptService,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(AlertInvestigationService::class.java)

    open fun investigate(alertUuid: String): AlertInvestigationResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val alert = securityAlertService.getByUuid(alertUuid)

        // 告警无标识（如 ip_blacklist 类）则不拉流水，仅凭告警元数据生成
        val attempts = alert.username?.takeIf { it.isNotBlank() }
            ?.let { loginAttemptService.listRecentByUsername(it, MAX_ATTEMPTS) }
            .orEmpty()

        val userPrompt = AlertInvestigationPromptBuilder.buildUserPrompt(
            alert = AlertInvestigationPromptBuilder.AlertFacts(
                alertType = alert.alertType.orEmpty(),
                severity = alert.severity,
                username = alert.username,
                clientIp = alert.clientIp,
                userAgent = alert.userAgent,
                occurredAt = alert.occurredAt?.toString().orEmpty(),
                detail = alert.detail,
                status = alert.status
            ),
            attempts = attempts.map {
                AlertInvestigationPromptBuilder.AttemptFacts(
                    attemptTime = it.attemptTime.toString(),
                    ipAddress = it.ipAddress,
                    userAgent = it.userAgent,
                    success = it.success,
                    failureReason = it.failureReason,
                    tenantId = it.tenantId
                )
            }
        )

        val result = completeWithRetry(userPrompt)
        logger.info(
            "告警调查摘要生成完成: alertUuid={}, alertType={}, attempts={}",
            alertUuid, alert.alertType, attempts.size
        )
        return AlertInvestigationResp(
            alertId = alert.uuid.orEmpty(),
            alertType = alert.alertType.orEmpty(),
            severity = alert.severity,
            username = alert.username,
            summary = result.summary,
            recommendations = result.recommendations,
            disclaimer = DISCLAIMER,
            status = STATUS_GENERATED
        )
    }

    private fun completeWithRetry(userPrompt: String): AlertInvestigationParser.InvestigationResult {
        try {
            return generate(userPrompt)
        } catch (first: Exception) {
            logger.info("告警调查摘要生成失败，重试 1 次: {}", first.message)
            try {
                return generate(userPrompt)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "告警调查摘要生成失败: ${second.message}")
            }
        }
    }

    private fun generate(userPrompt: String): AlertInvestigationParser.InvestigationResult {
        val response = llmChatClient.complete(
            LlmChatRequest(system = AlertInvestigationPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return AlertInvestigationParser.parse(response.content)
    }

    companion object {
        /** 告警调查装配的流水上限（prompt 内同值钳制） */
        const val MAX_ATTEMPTS = 20

        const val DISCLAIMER = "本摘要由 AI 依据系统记录生成，仅供调查参考，非处置依据"

        const val STATUS_GENERATED = "GENERATED"
    }
}
