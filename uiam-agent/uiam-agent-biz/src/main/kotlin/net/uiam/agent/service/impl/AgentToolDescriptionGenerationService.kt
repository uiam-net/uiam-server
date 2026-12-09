package net.uiam.agent.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.agent.domain.req.AgentToolDescriptionGenerateReq
import net.uiam.agent.domain.resp.AgentToolDescriptionSuggestionResp
import net.uiam.agent.repository.AgentToolRepository
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * MCP 工具描述 AI 生成服务（permission-explain P2，只读不落库）。
 *
 * 发现当前租户内描述为空的自建工具 → 分批组 prompt → LlmChatClient → 解析校验 →
 * 逐条 GENERATED/FAILED。应用走既有 PUT /admv1/agent-tools/{id}（人工确认）。
 */
@Service
open class AgentToolDescriptionGenerationService(
    private val agentToolRepository: AgentToolRepository,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(AgentToolDescriptionGenerationService::class.java)

    open fun generateMissingDescriptions(
        request: AgentToolDescriptionGenerateReq
    ): AgentToolDescriptionSuggestionResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val tenantId = RequestContext.requireTenantId()

        val targets = agentToolRepository.findMissingDescriptions(tenantId, request.maxCount)
        if (targets.isEmpty()) {
            return AgentToolDescriptionSuggestionResp(total = 0, generated = 0, failed = 0, items = emptyList())
        }

        val batchSize = llmProperties.maxBatchSize.coerceIn(1, 20)
        val items = targets.chunked(batchSize).flatMap { chunk -> generateChunk(chunk) }

        val generated = items.count { it.status == STATUS_GENERATED }
        val failed = items.count { it.status == STATUS_FAILED }
        logger.info("MCP 工具描述 AI 生成完成: tenantId={}, total={}, generated={}, failed={}", tenantId, items.size, generated, failed)
        return AgentToolDescriptionSuggestionResp(total = items.size, generated = generated, failed = failed, items = items)
    }

    private fun generateChunk(chunk: List<AgentToolEntity>): List<AgentToolDescriptionSuggestionResp.Item> {
        val allowedNames = chunk.mapNotNull { it.name }.toSet()
        val userPrompt = AgentToolDescriptionPromptBuilder.buildUserPrompt(chunk)
        val parsed: Map<String, String> = try {
            completeWithRetry(userPrompt, allowedNames)
        } catch (e: Exception) {
            logger.warn("MCP 工具描述 AI 批次生成失败: names={}, reason={}", allowedNames, e.message)
            return chunk.map { it.toFailedItem("生成失败: ${e.message}") }
        }
        return chunk.map { entity ->
            val name = entity.name.orEmpty()
            val raw = parsed[name]
            when {
                entity.uuid == null || name.isEmpty() -> entity.toFailedItem("工具缺少 name 或 uuid")
                raw == null -> entity.toFailedItem("AI 未返回该工具的有效描述")
                else -> try {
                    AgentToolDescriptionSuggestionResp.Item(
                        toolId = entity.uuid!!,
                        name = name,
                        displayName = entity.displayName ?: name,
                        suggestedDescription = AgentToolDescriptionPromptBuilder.validateDescription(raw),
                        status = STATUS_GENERATED
                    )
                } catch (e: IllegalArgumentException) {
                    entity.toFailedItem(e.message ?: "描述不合法")
                }
            }
        }
    }

    /** 解析失败（含 LLM 输出非法 JSON）重试 1 次 */
    private fun completeWithRetry(userPrompt: String, allowedNames: Set<String>): Map<String, String> {
        try {
            return parseCompletion(userPrompt, allowedNames)
        } catch (first: Exception) {
            logger.info("MCP 工具描述 AI 输出解析失败，重试 1 次: {}", first.message)
            return parseCompletion(userPrompt, allowedNames)
        }
    }

    private fun parseCompletion(userPrompt: String, allowedNames: Set<String>): Map<String, String> {
        val response = llmChatClient.complete(
            LlmChatRequest(system = AgentToolDescriptionPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return AgentToolDescriptionResultParser.parse(response.content, allowedNames)
    }

    private fun AgentToolEntity.toFailedItem(message: String) = AgentToolDescriptionSuggestionResp.Item(
        toolId = uuid.orEmpty(),
        name = name.orEmpty(),
        displayName = displayName ?: name.orEmpty(),
        status = STATUS_FAILED,
        message = message
    )

    companion object {
        const val STATUS_GENERATED = "GENERATED"
        const val STATUS_FAILED = "FAILED"
    }
}
