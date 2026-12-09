package net.uiam.audit.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.resp.AuditNaturalQueryResp
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.time.LocalDateTime
import java.time.OffsetDateTime

/**
 * 审计日志自然语言查询服务（audit-nl-query P8，只读不落库）。
 *
 * LLM 只负责把自然语言问题翻译成受限查询参数（解析层钳制，见
 * [AuditNaturalQueryParser]）；结果行来自 [IAuditLogService.queryPage]
 * 的真实查询，与翻译参数同屏回传可互相校验。租户闸由 controller 解析
 * 后以 tenantCode 传入（与 AuditLogController.resolveTenantCode 同语义）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Service
open class AuditNaturalQueryService(
    private val auditLogService: IAuditLogService,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(AuditNaturalQueryService::class.java)

    /**
     * @param tenantCode 租户编码（null = system_admin 全局查询）
     */
    open fun answer(question: String, tenantCode: String?): AuditNaturalQueryResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val trimmed = question.trim()
        throwError(should = trimmed.isEmpty(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "问题不能为空")
        throwError(
            should = trimmed.length > MAX_QUESTION_LENGTH,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "问题长度不能超过 %d 个字符",
            MAX_QUESTION_LENGTH
        )

        val userPrompt = AuditNaturalQueryPromptBuilder.buildUserPrompt(trimmed, OffsetDateTime.now().toString())
        val spec = completeWithRetry(userPrompt)

        val start = LocalDateTime.now().minusHours(spec.hoursBack.toLong())
        val page = auditLogService.queryPage(
            tenantCode = tenantCode,
            auditType = spec.auditType,
            action = spec.action,
            module = spec.module,
            userId = spec.username,
            result = spec.result,
            keyword = spec.keyword,
            startTime = start,
            endTime = null,
            pageNum = 1,
            pageSize = spec.limit
        )

        logger.info(
            "审计自然语言查询完成: tenantCode={}, hoursBack={}, total={}",
            tenantCode, spec.hoursBack, page.pagination.total
        )
        return AuditNaturalQueryResp(
            question = trimmed,
            interpreted = AuditNaturalQueryResp.InterpretedQuery(
                auditType = spec.auditType?.code,
                action = spec.action?.code,
                result = spec.result,
                module = spec.module,
                keyword = spec.keyword,
                username = spec.username,
                hoursBack = spec.hoursBack,
                limit = spec.limit
            ),
            total = page.pagination.total,
            logs = page.data.map { toBrief(it) },
            disclaimer = DISCLAIMER,
            status = STATUS_GENERATED
        )
    }

    private fun toBrief(entity: AuditLogEntity): AuditNaturalQueryResp.AuditLogBrief =
        AuditNaturalQueryResp.AuditLogBrief(
            uuid = entity.uuid,
            createdAt = entity.createdAt?.toString(),
            auditType = entity.auditType,
            action = entity.action,
            module = entity.module,
            username = entity.username,
            result = entity.result,
            clientIp = entity.clientIp,
            description = entity.description?.take(MAX_DESCRIPTION_LENGTH)
        )

    private fun completeWithRetry(userPrompt: String): AuditNaturalQueryParser.QuerySpec {
        try {
            return complete(userPrompt)
        } catch (first: Exception) {
            logger.info("审计查询参数翻译失败，重试 1 次: {}", first.message)
            try {
                return complete(userPrompt)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "审计查询参数翻译失败: ${second.message}")
            }
        }
    }

    private fun complete(userPrompt: String): AuditNaturalQueryParser.QuerySpec {
        val response = llmChatClient.complete(
            LlmChatRequest(system = AuditNaturalQueryPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return AuditNaturalQueryParser.parse(response.content)
    }

    companion object {
        /** 问题长度上限 */
        const val MAX_QUESTION_LENGTH = 500

        /** 描述截断长度 */
        const val MAX_DESCRIPTION_LENGTH = 200

        const val DISCLAIMER = "本结果由 AI 翻译查询参数后执行真实审计查询，结果以 interpreted 参数与日志行为准，仅供排查参考"

        const val STATUS_GENERATED = "GENERATED"
    }
}
