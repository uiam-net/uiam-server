package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.req.PermissionDescriptionGenerateReq
import net.uiam.authz.domain.resp.PermissionDescriptionSuggestionResp
import net.uiam.authz.repository.PermissionRepository
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * 权限描述 AI 生成服务（P1 同步有界批量）。
 *
 * 只产建议不落库：发现目标 → 分批组 prompt → LlmChatClient → 解析校验 → 逐条 GENERATED/FAILED。
 * 提示词上下文只含当前租户/空间数据；解析失败整批重试 1 次后标 FAILED。
 */
@Service
open class PermissionDescriptionGenerationService(
    private val permissionRepository: PermissionRepository,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(PermissionDescriptionGenerationService::class.java)

    open fun generateMissingDescriptions(
        request: PermissionDescriptionGenerateReq
    ): PermissionDescriptionSuggestionResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()

        val targets = permissionRepository.findMissingDescriptions(
            tenantId, spaceId, request.type, request.maxCount
        )
        if (targets.isEmpty()) {
            return PermissionDescriptionSuggestionResp(total = 0, generated = 0, failed = 0, items = emptyList())
        }

        val examples = permissionRepository.findDescriptionExamples(tenantId, spaceId, EXAMPLE_LIMIT)
            .mapNotNull { p ->
                val code = p.code ?: return@mapNotNull null
                val description = p.description?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                code to description
            }

        val batchSize = llmProperties.maxBatchSize.coerceIn(1, 20)
        val items = targets.chunked(batchSize).flatMap { chunk -> generateChunk(chunk, examples) }

        val generated = items.count { it.status == STATUS_GENERATED }
        val failed = items.count { it.status == STATUS_FAILED }
        logger.info(
            "权限描述 AI 生成完成: tenantId={}, spaceId={}, total={}, generated={}, failed={}",
            tenantId, spaceId, items.size, generated, failed
        )
        return PermissionDescriptionSuggestionResp(
            total = items.size,
            generated = generated,
            failed = failed,
            items = items
        )
    }

    private fun generateChunk(
        chunk: List<PermissionEntity>,
        examples: List<Pair<String, String>>
    ): List<PermissionDescriptionSuggestionResp.Item> {
        val allowedCodes = chunk.mapNotNull { it.code }.toSet()
        val userPrompt = PermissionDescriptionPromptBuilder.buildUserPrompt(chunk, examples)
        val parsed: Map<String, String> = try {
            completeWithRetry(userPrompt, allowedCodes)
        } catch (e: Exception) {
            logger.warn("权限描述 AI 批次生成失败: codes={}, reason={}", allowedCodes, e.message)
            return chunk.map { it.toFailedItem("生成失败: ${e.message}") }
        }
        return chunk.map { entity ->
            val code = entity.code.orEmpty()
            val description = parsed[code]
            when {
                entity.uuid == null || code.isEmpty() -> entity.toFailedItem("权限缺少 code 或 uuid")
                description == null -> entity.toFailedItem("AI 未返回该条目的有效描述")
                else -> PermissionDescriptionSuggestionResp.Item(
                    permissionId = entity.uuid!!,
                    code = code,
                    name = entity.name.orEmpty(),
                    suggestedDescription = description,
                    status = STATUS_GENERATED
                )
            }
        }
    }

    /** 解析失败（含 LLM 输出非法 JSON）重试 1 次 */
    private fun completeWithRetry(userPrompt: String, allowedCodes: Set<String>): Map<String, String> {
        try {
            return parseCompletion(userPrompt, allowedCodes)
        } catch (first: Exception) {
            logger.info("权限描述 AI 输出解析失败，重试 1 次: {}", first.message)
            return parseCompletion(userPrompt, allowedCodes)
        }
    }

    private fun parseCompletion(userPrompt: String, allowedCodes: Set<String>): Map<String, String> {
        val response = llmChatClient.complete(
            LlmChatRequest(system = PermissionDescriptionPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return PermissionDescriptionResultParser.parse(response.content, allowedCodes)
    }

    private fun PermissionEntity.toFailedItem(message: String) = PermissionDescriptionSuggestionResp.Item(
        permissionId = uuid.orEmpty(),
        code = code.orEmpty(),
        name = name.orEmpty(),
        status = STATUS_FAILED,
        message = message
    )

    companion object {
        const val STATUS_GENERATED = "GENERATED"
        const val STATUS_FAILED = "FAILED"
        const val EXAMPLE_LIMIT = 5
    }
}
