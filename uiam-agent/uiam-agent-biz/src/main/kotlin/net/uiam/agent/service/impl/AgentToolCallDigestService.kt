package net.uiam.agent.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.resp.AgentToolCallDigestResp
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.search.AuditLogRsqlFilterAdapter
import net.uiam.audit.service.IAuditLogService
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * Agent 工具调用轨迹解读服务（agent-toolcall-digest P10，只读不落库）。
 *
 * 确定性聚合（计数/成功失败/高频工具/最近调用）→ LLM 生成治理叙事。
 * 聚合数字与叙述同屏可互相校验；查询条件只由服务端数据（clientId 来自
 * 应用注册表）拼装，不含任何用户/LLM 输入，无注入面。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Service
open class AgentToolCallDigestService(
    private val agentIdentityRepository: AgentIdentityRepository,
    private val applicationAdminService: IApplicationAdminService,
    private val auditLogService: IAuditLogService,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(AgentToolCallDigestService::class.java)

    open fun digest(agentUuid: String, days: Int?): AgentToolCallDigestResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val tenantId = RequestContext.requireTenantId()
        val agent = agentIdentityRepository.findByUuid(agentUuid)
            ?.takeIf { it.tenantId == tenantId }
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "Agent 不存在")
        val windowDays = (days ?: DEFAULT_DAYS).coerceIn(MIN_DAYS, MAX_DAYS)
        val clientId = resolveClientId(agent)

        // 查询条件仅由服务端数据拼装（clientId 来自应用注册表），防御性再收紧字符集
        val safeClientId = clientId.filter { it.isLetterOrDigit() || it == '-' || it == '.' || it == '_' }
        val cutoffIso = java.time.LocalDateTime.now(java.time.ZoneOffset.UTC)
            .minusDays(windowDays.toLong())
            .truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
            .toString()
        val extra = AuditLogRsqlFilterAdapter.parse("action=='TOOL_CALL';username=='$safeClientId';created_at=ge='$cutoffIso'") { null }
        val page = auditLogService.queryPageByFilter(
            tenantCode = RequestContext.getTenantCode().ifBlank { null },
            extraCondition = extra,
            orderBy = AuditLogRsqlFilterAdapter.sort(null),
            pageNum = 1,
            pageSize = MAX_CONSIDERED
        )
        val rows = page.data
        val truncated = page.pagination.total > MAX_CONSIDERED

        val successCount = rows.count { it.result == "SUCCESS" }
        val failureCount = rows.count { it.result == "FAILURE" }
        val topTools = rows
            .groupingBy { it.targetName.orEmpty() }
            .eachCount()
            .toList()
            .sortedByDescending { it.second }
            .take(MAX_TOP_TOOLS)
        val recentCalls = rows.take(MAX_RECENT_CALLS).map { row: AuditLogEntity ->
            AgentToolCallDigestResp.ToolCallBrief(
                tool = row.targetName.orEmpty(),
                result = row.result,
                errorMessage = row.errorMessage?.take(MAX_ERROR_LENGTH),
                occurredAt = row.createdAt?.toString(),
                durationMs = row.duration
            )
        }

        val userPrompt = AgentToolCallDigestPromptBuilder.buildUserPrompt(
            AgentToolCallDigestPromptBuilder.DigestFacts(
                agentName = agent.displayName.orEmpty(),
                clientId = clientId,
                windowDays = windowDays,
                totalCalls = page.pagination.total,
                successCount = successCount,
                failureCount = failureCount,
                topTools = topTools,
                recentCalls = recentCalls.map {
                    AgentToolCallDigestPromptBuilder.DigestFacts.RecentCall(
                        tool = it.tool,
                        result = it.result,
                        errorMessage = it.errorMessage,
                        occurredAt = it.occurredAt
                    )
                }
            )
        )
        val narrative = completeWithRetry(userPrompt)
        logger.info(
            "Agent 工具调用解读生成完成: tenantId={}, agentUuid={}, total={}, considered={}",
            tenantId, agentUuid, page.pagination.total, rows.size
        )
        return AgentToolCallDigestResp(
            agentId = agent.uuid.orEmpty(),
            agentName = agent.displayName.orEmpty(),
            clientId = clientId,
            windowDays = windowDays,
            totalCalls = page.pagination.total,
            consideredCount = rows.size,
            truncated = truncated,
            successCount = successCount,
            failureCount = failureCount,
            topTools = topTools.map { AgentToolCallDigestResp.ToolCount(tool = it.first, count = it.second) },
            recentCalls = recentCalls,
            digest = narrative.digest,
            riskItems = narrative.riskItems,
            disclaimer = DISCLAIMER,
            status = STATUS_GENERATED
        )
    }

    /** clientId = 实例化时应用 code（agent-{agentCode}）；应用查不到退化为展示名关键词 */
    private fun resolveClientId(agent: AgentIdentityEntity): String {
        val applicationId = agent.applicationId ?: return agent.displayName.orEmpty()
        return applicationAdminService.getApplication(applicationId.toString())?.code
            ?: agent.displayName.orEmpty()
    }

    private fun completeWithRetry(userPrompt: String): AgentToolCallDigestParser.DigestNarrative {
        try {
            return complete(userPrompt)
        } catch (first: Exception) {
            logger.info("Agent 工具调用解读生成失败，重试 1 次: {}", first.message)
            try {
                return complete(userPrompt)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "Agent 工具调用解读生成失败: ${second.message}")
            }
        }
    }

    private fun complete(userPrompt: String): AgentToolCallDigestParser.DigestNarrative {
        val response = llmChatClient.complete(
            LlmChatRequest(system = AgentToolCallDigestPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return AgentToolCallDigestParser.parse(response.content)
    }

    companion object {
        const val DEFAULT_DAYS = 7
        const val MIN_DAYS = 1
        const val MAX_DAYS = 90

        /** 聚合行数上限（超出 truncated 标记） */
        const val MAX_CONSIDERED = 200

        /** 高频工具条数上限 */
        const val MAX_TOP_TOOLS = 10

        /** 最近调用条数上限 */
        const val MAX_RECENT_CALLS = 10

        /** 错误消息截断长度 */
        const val MAX_ERROR_LENGTH = 200

        const val DISCLAIMER = "本解读由 AI 依据审计聚合事实生成，数字以 metrics 为准，仅供治理参考，不构成处置决策"

        const val STATUS_GENERATED = "GENERATED"
    }
}
