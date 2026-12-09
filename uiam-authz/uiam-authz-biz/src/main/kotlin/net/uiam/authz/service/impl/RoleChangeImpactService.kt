package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authz.domain.req.RoleChangeImpactReq
import net.uiam.authz.domain.resp.RoleChangeImpactResp
import net.uiam.authz.repository.PermissionRepository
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
 * 角色权限变更影响说明服务（role-change-impact P7，只读不落库）。
 *
 * 候选完整权限集 vs 当前集的确定性 diff（新增/移除 + 持有人数）→ LLM 影响说明与风险提示。
 * 保存仍走既有权限分配接口；无差异短路 NO_CHANGE 不调 LLM。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Service
open class RoleChangeImpactService(
    private val roleRepository: RoleRepository,
    private val roleService: IRoleService,
    private val subjectRoleRepository: SubjectRoleRepository,
    private val permissionRepository: PermissionRepository,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(RoleChangeImpactService::class.java)

    open fun explain(roleUuid: String, req: RoleChangeImpactReq): RoleChangeImpactResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val tenantId = RequestContext.requireTenantId()
        val role = roleRepository.findByUuid(roleUuid, tenantId)
            ?: throwError(ErrorCodeEnum.PERMISSION_NOT_FOUND, "角色不存在")
        val internalId = role.id
            ?: throwError(ErrorCodeEnum.PERMISSION_NOT_FOUND, "角色内部 ID 缺失")

        val currentCodes = roleService.getPermissionsByRole(internalId).toSet()
        // 候选集与赋权接口同键空间（权限 uuid）→ 解析为 code 后 diff；未知 uuid 视为脏数据跳过
        val directory = permissionRepository.findAllActive()
        val codeByUuid = directory.mapNotNull { p -> p.uuid?.let { it to (p.code ?: "") } }.toMap()
        val nameByCode = directory.mapNotNull { p -> p.code?.let { it to (p.name ?: it) } }.toMap()
        val targetCodes = req.permissionUuids.mapNotNull { uuid -> codeByUuid[uuid.trim()] }.toSet()
        val addedCodes = (targetCodes - currentCodes).sorted()
        val removedCodes = (currentCodes - targetCodes).sorted()
        val holderCount = subjectRoleRepository.countByRoleId(internalId)

        if (addedCodes.isEmpty() && removedCodes.isEmpty()) {
            return noChangeResp(role, holderCount)
        }

        val added = addedCodes.map { RoleChangeImpactResp.PermissionBrief(it, nameByCode[it] ?: it) }
        val removed = removedCodes.map { RoleChangeImpactResp.PermissionBrief(it, nameByCode[it] ?: it) }

        val userPrompt = RoleChangeImpactPromptBuilder.buildUserPrompt(
            RoleChangeImpactPromptBuilder.ChangeFacts(
                roleCode = role.code.orEmpty(),
                roleName = role.name.orEmpty(),
                holderCount = holderCount,
                added = added.map { RoleChangeImpactPromptBuilder.PermissionFact(it.code, it.name) },
                removed = removed.map { RoleChangeImpactPromptBuilder.PermissionFact(it.code, it.name) }
            )
        )

        val narrative = completeWithRetry(userPrompt)
        logger.info(
            "角色变更影响说明生成完成: tenantId={}, roleUuid={}, added={}, removed={}, holders={}",
            tenantId, roleUuid, added.size, removed.size, holderCount
        )
        return RoleChangeImpactResp(
            roleId = role.uuid.orEmpty(),
            roleCode = role.code.orEmpty(),
            roleName = role.name.orEmpty(),
            added = added,
            removed = removed,
            holderCount = holderCount,
            impactSummary = narrative.impactSummary,
            riskItems = narrative.riskItems,
            disclaimer = DISCLAIMER,
            status = STATUS_GENERATED
        )
    }

    private fun noChangeResp(role: net.uiam.authz.domain.entity.RoleEntity, holderCount: Int): RoleChangeImpactResp =
        RoleChangeImpactResp(
            roleId = role.uuid.orEmpty(),
            roleCode = role.code.orEmpty(),
            roleName = role.name.orEmpty(),
            added = emptyList(),
            removed = emptyList(),
            holderCount = holderCount,
            impactSummary = "权限集与当前一致，无变更。",
            riskItems = emptyList(),
            disclaimer = DISCLAIMER,
            status = STATUS_NO_CHANGE
        )

    private fun completeWithRetry(userPrompt: String): RoleChangeImpactParser.ImpactNarrative {
        try {
            return generate(userPrompt)
        } catch (first: Exception) {
            logger.info("角色变更影响说明生成失败，重试 1 次: {}", first.message)
            try {
                return generate(userPrompt)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "角色变更影响说明生成失败: ${second.message}")
            }
        }
    }

    private fun generate(userPrompt: String): RoleChangeImpactParser.ImpactNarrative {
        val response = llmChatClient.complete(
            LlmChatRequest(system = RoleChangeImpactPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return RoleChangeImpactParser.parse(response.content)
    }

    companion object {
        const val DISCLAIMER = "本说明由 AI 依据差异清单生成，清单以 added/removed 为准，非授权决策"

        const val STATUS_GENERATED = "GENERATED"
        const val STATUS_NO_CHANGE = "NO_CHANGE"
    }
}
