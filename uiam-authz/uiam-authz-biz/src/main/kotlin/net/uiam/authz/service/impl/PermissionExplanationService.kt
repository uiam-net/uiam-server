package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authz.domain.req.PermissionExplainReq
import net.uiam.authz.domain.resp.PermissionExplainResp
import net.uiam.authz.service.IPermissionService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository

/**
 * 用户权限解释服务（permission-explain P2，只读不落库）。
 *
 * 装配成员的有效角色/权限/数据范围（全部来自现成反查 API）→ LLM 生成中文解释。
 * 解释是系统当前配置的描述，不构成授权决策；disclaimer 独立字段返回。
 */
@Service
open class PermissionExplanationService(
    private val membershipRepository: MembershipRepository,
    private val permissionService: IPermissionService,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(PermissionExplanationService::class.java)

    open fun explain(request: PermissionExplainReq): PermissionExplainResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val tenantId = RequestContext.requireTenantId()
        val membership = membershipRepository.findMembershipByUuid(request.userId)
            ?.takeIf { it.tenantId == tenantId }
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员不存在")
        val membershipId = membership.id
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员内部 ID 缺失")

        val roles = permissionService.getUserEffectiveRoles(membershipId)
        val permissions = permissionService.getUserPermissions(membershipId)
        val dataScope = permissionService.getUserDataScope(membershipId)

        val userPrompt = PermissionExplanationPromptBuilder.buildUserPrompt(
            userName = membership.displayName.orEmpty(),
            roles = roles.map(PermissionExplanationPromptBuilder::fromRole),
            permissions = permissions.map(PermissionExplanationPromptBuilder::fromPermission),
            dataScopeType = dataScope.type?.name,
            customScopeDeptCount = dataScope.deptIds.size
        )
        val explanation = completeWithRetry(userPrompt)
        logger.info("用户权限解释生成完成: tenantId={}, membershipUuid={}, roles={}, permissions={}", tenantId, request.userId, roles.size, permissions.size)
        return PermissionExplainResp(
            userId = request.userId,
            userName = membership.displayName.orEmpty(),
            explanation = explanation,
            disclaimer = DISCLAIMER
        )
    }

    private fun completeWithRetry(userPrompt: String): String {
        try {
            return generate(userPrompt)
        } catch (first: Exception) {
            logger.info("权限解释生成失败，重试 1 次: {}", first.message)
            try {
                return generate(userPrompt)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "权限解释生成失败: ${second.message}")
            }
        }
    }

    private fun generate(userPrompt: String): String {
        val response = llmChatClient.complete(
            LlmChatRequest(system = PermissionExplanationPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return PermissionExplanationPromptBuilder.validateExplanation(response.content)
    }

    companion object {
        const val DISCLAIMER = "以下内容为系统当前权限配置的自动描述，仅供参考，不构成授权决策。"
    }
}
