package net.uiam.authz.engine.abac

import org.springframework.stereotype.Component
import net.uiam.authz.domain.entity.AbacPolicyEntity
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.enums.PolicyEffectEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationModel
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.engine.ActionMatcher
import net.uiam.authz.repository.AbacPolicyRepository

/**
 * ABAC 授权模型（多模型权限系统）
 *
 * 1. 取作用域内启用策略（租户全局 + 绑定空间，仓储缓存）；
 * 2. 按 action 通配与 resource_type 过滤候选；
 * 3. 对候选求值 SpEL 条件（无条件=恒真）；
 * 4. deny-override 组合：任一 DENY 命中即拒，否则首个 PERMIT，否则 NOT_APPLICABLE。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Component
class AbacAuthorizationModel(
    private val abacPolicyRepository: AbacPolicyRepository,
    private val conditionEvaluator: AbacConditionEvaluator,
) : AuthorizationModel {

    override fun type(): AuthzModelTypeEnum = AuthzModelTypeEnum.ABAC

    override fun evaluate(request: AuthorizationRequest): AuthorizationDecision {
        val tenantId = request.tenantId
            ?: return AuthorizationDecision.notApplicable(type(), "无租户上下文，无策略可匹配")
        val policies = abacPolicyRepository.findActivePolicies(tenantId, request.spaceId)
        val candidates = policies.filter { matches(it, request) }

        var permitHit: AbacPolicyEntity? = null
        var approvalHit: AbacPolicyEntity? = null
        for (policy in candidates) {
            val conditionMet = policy.condition
                ?.let { conditionEvaluator.evaluate(it, request) }
                ?: true
            if (!conditionMet) {
                continue
            }
            when (policy.effectEnum()) {
                PolicyEffectEnum.DENY -> return AuthorizationDecision.deny(
                    type(),
                    "ABAC 命中拒绝策略: ${policy.name}",
                    matchedPolicyUuid = policy.uuid,
                    reasonCode = "ABAC_POLICY_DENIED",
                )
                PolicyEffectEnum.REQUIRE_APPROVAL -> if (approvalHit == null) {
                    approvalHit = policy
                }
                PolicyEffectEnum.PERMIT -> if (permitHit == null) {
                    permitHit = policy
                }
                null -> Unit
            }
        }
        if (approvalHit != null) {
            return AuthorizationDecision.requireApproval(
                type(),
                "ABAC 触发动作审批策略: ${approvalHit.name}",
                matchedPolicyUuid = approvalHit.uuid,
            )
        }
        return permitHit?.let {
            AuthorizationDecision(
                value = AuthorizationDecision.DecisionValue.PERMIT,
                model = type(),
                reason = "ABAC 命中允许策略: ${it.name}",
                matchedPolicyUuid = it.uuid,
            )
        } ?: AuthorizationDecision.notApplicable(type(), "ABAC 无策略命中")
    }

    /** action 通配命中 且 resource_type 匹配（null=任意） */
    private fun matches(policy: AbacPolicyEntity, request: AuthorizationRequest): Boolean {
        val action = policy.action ?: return false
        if (!ActionMatcher.matches(action, request.action)) {
            return false
        }
        val resourceType = policy.resourceType ?: return true
        return resourceType == request.resource.type
    }
}
