package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.resp.PermissionRecommendationResp
import net.uiam.authz.repository.PermissionRepository
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * 权限集推荐服务（perm-recommend P9，只读不落库）。
 *
 * 权限目录（findAllActive，与 change-impact 同源）确定性截断到
 * [MAX_CANDIDATES] 条喂给 LLM；LLM 只能在目录白名单内选（解析层钳制）。
 * 推荐结果由管理员确认后并入勾选，保存仍走既有赋权接口。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Service
open class PermissionRecommendationService(
    private val permissionRepository: PermissionRepository,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(PermissionRecommendationService::class.java)

    open fun recommend(requirement: String): PermissionRecommendationResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val trimmed = requirement.trim()
        throwError(should = trimmed.isEmpty(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "需求描述不能为空")
        throwError(
            should = trimmed.length > MAX_REQUIREMENT_LENGTH,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "需求描述长度不能超过 %d 个字符",
            MAX_REQUIREMENT_LENGTH
        )

        val catalog = permissionRepository.findAllActive()
        throwError(should = catalog.isEmpty(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "权限目录为空，无法推荐")

        val candidates = catalog.take(MAX_CANDIDATES)
        val truncated = catalog.size > MAX_CANDIDATES
        val codeDirectory = catalog.associateBy { it.code.orEmpty() }

        val userPrompt = PermissionRecommendationPromptBuilder.buildUserPrompt(trimmed, candidates)
        val parsed = completeWithRetry(userPrompt, codeDirectory.keys)

        val recommendations = parsed.recommendations.mapNotNull { pick ->
            val entity = codeDirectory[pick.code] ?: return@mapNotNull null
            PermissionRecommendationResp.PermissionRecommendationItem(
                permission = PermissionRecommendationResp.PermissionBrief(
                    uuid = entity.uuid,
                    code = entity.code.orEmpty(),
                    name = entity.name.orEmpty(),
                    type = entity.type
                ),
                reason = pick.reason
            )
        }

        logger.info(
            "权限推荐生成完成: catalogSize={}, candidates={}, recommended={}",
            catalog.size, candidates.size, recommendations.size
        )
        return PermissionRecommendationResp(
            requirement = trimmed,
            summary = parsed.summary,
            recommendations = recommendations,
            consideredCount = candidates.size,
            truncated = truncated,
            disclaimer = DISCLAIMER,
            status = STATUS_GENERATED
        )
    }

    private fun completeWithRetry(userPrompt: String, validCodes: Set<String>): PermissionRecommendationParser.ParsedRecommendation {
        try {
            return complete(userPrompt, validCodes)
        } catch (first: Exception) {
            logger.info("权限推荐生成失败，重试 1 次: {}", first.message)
            try {
                return complete(userPrompt, validCodes)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "权限推荐生成失败: ${second.message}")
            }
        }
    }

    private fun complete(userPrompt: String, validCodes: Set<String>): PermissionRecommendationParser.ParsedRecommendation {
        val response = llmChatClient.complete(
            LlmChatRequest(system = PermissionRecommendationPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return PermissionRecommendationParser.parse(response.content, validCodes)
    }

    companion object {
        /** 需求描述长度上限 */
        const val MAX_REQUIREMENT_LENGTH = 500

        /** 喂给 LLM 的目录条数上限（超出的确定性截断，Resp.truncated 标记） */
        const val MAX_CANDIDATES = 400

        const val DISCLAIMER = "推荐结果由 AI 依据权限目录生成，仅供配置参考；请人工确认后再保存，最终权限以赋权接口提交为准"

        const val STATUS_GENERATED = "GENERATED"
    }
}
