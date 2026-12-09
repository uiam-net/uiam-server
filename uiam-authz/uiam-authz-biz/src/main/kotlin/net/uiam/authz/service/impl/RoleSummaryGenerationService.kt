package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authz.domain.resp.RoleSummarySuggestionResp
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.IRoleService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * 角色摘要生成服务（permission-explain P2，只读不落库）。
 *
 * 装配角色元数据 + 权限码清单 + 持有人数 → LLM 生成一句中文职责描述建议。
 * 确认后由前端走既有 PUT /admv1/roles/{uuid} 回写 description。
 */
@Service
open class RoleSummaryGenerationService(
    private val roleRepository: RoleRepository,
    private val roleService: IRoleService,
    private val subjectRoleRepository: SubjectRoleRepository,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(RoleSummaryGenerationService::class.java)

    open fun summarize(roleId: String): RoleSummarySuggestionResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val tenantId = RequestContext.requireTenantId()
        val role = roleRepository.findByUuid(roleId, tenantId)
            ?: throwError(ErrorCodeEnum.PERMISSION_NOT_FOUND, "角色不存在")
        val internalId = role.id
            ?: throwError(ErrorCodeEnum.PERMISSION_NOT_FOUND, "角色内部 ID 缺失")

        val permissionCodes = roleService.getPermissionsByRole(internalId)
        val userCount = subjectRoleRepository.countByRoleId(internalId)

        val userPrompt = RoleSummaryPromptBuilder.buildUserPrompt(
            roleCode = role.code.orEmpty(),
            roleName = role.name.orEmpty(),
            roleType = role.type.orEmpty(),
            roleLevel = role.level,
            permissionCodes = permissionCodes,
            userCount = userCount
        )
        val description = completeWithRetry(userPrompt)
        logger.info("角色摘要生成完成: tenantId={}, roleUuid={}, permissions={}, users={}", tenantId, roleId, permissionCodes.size, userCount)
        return RoleSummarySuggestionResp(
            roleId = role.uuid.orEmpty(),
            roleCode = role.code.orEmpty(),
            roleName = role.name.orEmpty(),
            suggestedDescription = description,
            status = STATUS_GENERATED
        )
    }

    private fun completeWithRetry(userPrompt: String): String {
        try {
            return generate(userPrompt)
        } catch (first: Exception) {
            logger.info("角色摘要生成失败，重试 1 次: {}", first.message)
            try {
                return generate(userPrompt)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "角色摘要生成失败: ${second.message}")
            }
        }
    }

    private fun generate(userPrompt: String): String {
        val response = llmChatClient.complete(
            LlmChatRequest(system = RoleSummaryPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return RoleSummaryPromptBuilder.validateDescription(response.content)
    }

    companion object {
        const val STATUS_GENERATED = "GENERATED"
    }
}
