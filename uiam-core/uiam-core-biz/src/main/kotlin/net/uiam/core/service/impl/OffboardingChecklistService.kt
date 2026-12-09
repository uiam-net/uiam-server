package net.uiam.core.service.impl

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.stereotype.Service
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.resp.OffboardingChecklistResp
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.authz.IUserRoleQueryService
import net.uiam.core.service.connector.IUserIdentityBindingQueryPort
import net.uiam.authn.service.IPersonalApiKeyService
import net.uiam.dept.service.IOrganizationService

/**
 * 离职交接检查单服务（offboarding P13，只读不落库）。
 *
 * 确定性盘点（角色/API keys/负责部门/身份源绑定，全部现成查询）→
 * LLM 生成移交摘要与关注项。数字与叙述同屏可互相校验；处置动作
 * （suspend/角色移除/key 删除/解绑）仍走既有端点。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Service
open class OffboardingChecklistService(
    private val membershipRepository: MembershipRepository,
    private val userRoleQueryService: IUserRoleQueryService,
    private val personalApiKeyService: IPersonalApiKeyService,
    private val organizationService: IOrganizationService,
    private val bindingQueryPort: ObjectProvider<IUserIdentityBindingQueryPort>,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(OffboardingChecklistService::class.java)

    open fun generate(userUuid: String): OffboardingChecklistResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val tenantId = RequestContext.requireTenantId()
        val membership = membershipRepository.findMembershipByUuid(userUuid)
            ?.takeIf { it.tenantId == tenantId }
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员不存在")
        val membershipId = membership.id
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员内部 ID 缺失")

        val roles = userRoleQueryService.getUserRoles(membershipId).map {
            OffboardingChecklistResp.RoleItem(code = it.code, name = it.name)
        }
        val apiKeys = personalApiKeyService.listApiKeys(membershipId, tenantId).map {
            OffboardingChecklistResp.ApiKeyItem(name = it.name, prefix = it.prefix, status = it.status)
        }

        val spaceId = RequestContext.getSpaceId()
        val ledDepartments = if (spaceId == null) {
            emptyList()
        } else {
            organizationService.getOrganizationsByMembership(membershipId, spaceId)
                .filter { it.leaderId != null && it.leaderId == membership.uuid }
                .map { OffboardingChecklistResp.DepartmentItem(name = it.name, path = it.path) }
        }

        // 社交绑定按 identity id 存取（connector_social_bindings.user_id 的全仓口径），不是 membership id
        val bindingPort = bindingQueryPort.ifAvailable
        val bindings = membership.identityId?.let { identityId ->
            bindingPort?.listBindings(identityId)?.map {
                OffboardingChecklistResp.BindingItem(connectorType = it.connectorType, accountLabel = it.accountLabel)
            }
        } ?: emptyList()

        val userPrompt = OffboardingChecklistPromptBuilder.buildUserPrompt(
            OffboardingChecklistPromptBuilder.ChecklistFacts(
                displayName = membership.displayName.orEmpty(),
                roles = roles.map { it.code to it.name },
                apiKeys = apiKeys.map { Triple(it.name, it.prefix, it.status) },
                ledDepartments = ledDepartments.map { it.name to it.path },
                identityBindings = bindings.map { it.connectorType to it.accountLabel },
                bindingsAvailable = bindingPort != null
            )
        )
        val narrative = completeWithRetry(userPrompt)
        logger.info(
            "离职交接检查单生成完成: tenantId={}, membershipUuid={}, roles={}, apiKeys={}, ledDepts={}, bindings={}",
            tenantId, userUuid, roles.size, apiKeys.size, ledDepartments.size, bindings.size
        )
        return OffboardingChecklistResp(
            userId = membership.uuid.orEmpty(),
            username = membership.username,
            displayName = membership.displayName,
            roles = roles,
            apiKeys = apiKeys,
            ledDepartments = ledDepartments,
            identityBindings = bindings,
            bindingsAvailable = bindingPort != null,
            summary = narrative.summary,
            riskItems = narrative.riskItems,
            disclaimer = DISCLAIMER,
            status = STATUS_GENERATED
        )
    }

    private fun completeWithRetry(userPrompt: String): OffboardingChecklistParser.ChecklistNarrative {
        try {
            return complete(userPrompt)
        } catch (first: Exception) {
            logger.info("离职交接检查单生成失败，重试 1 次: {}", first.message)
            try {
                return complete(userPrompt)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "离职交接检查单生成失败: ${second.message}")
            }
        }
    }

    private fun complete(userPrompt: String): OffboardingChecklistParser.ChecklistNarrative {
        val response = llmChatClient.complete(
            LlmChatRequest(system = OffboardingChecklistPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return OffboardingChecklistParser.parse(response.content)
    }

    companion object {
        const val DISCLAIMER = "本检查单由 AI 依据确定性资产盘点生成，清单以查询结果为准，仅供交接参考；处置请走对应管理端点"

        const val STATUS_GENERATED = "GENERATED"
    }
}
