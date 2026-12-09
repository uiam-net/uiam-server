package net.uiam.authz.engine

import org.springframework.stereotype.Service
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.engine.abac.AbacConditionEvaluator
import net.uiam.authz.engine.abac.AttributeContributor
import net.uiam.authz.service.IPolicyDecisionService
import net.uiam.authz.service.PermissionCheckService
import net.uiam.core.context.RequestContext

/**
 * 按空间绑定模型路由的权限检查器（多模型权限系统）
 *
 * 两套 `@RequiresPermission` 切面的统一委托点：
 * - 空间绑定 RBAC（含 null space 回落）→ 存量 [PermissionCheckService]，行为零变化；
 * - 空间绑定 ABAC/ACL → 组装 [AuthorizationRequest]（属性由 [AttributeContributor] 贡献）
 *   经 [IPolicyDecisionService] 判定，PERMIT 即放行（fail-closed：其余一律拒绝）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Service
open class ModelRoutedPermissionChecker(
    private val spaceModelResolver: SpaceModelResolver,
    private val policyDecisionService: IPolicyDecisionService,
    private val permissionCheckService: PermissionCheckService,
    contributors: List<AttributeContributor>,
) {

    /** subject 命名空间贡献者 */
    private val subjectContributors =
        contributors.filter { it.namespace() == AbacConditionEvaluator.NAMESPACE_SUBJECT }

    /** env 命名空间贡献者 */
    private val environmentContributors =
        contributors.filter { it.namespace() == AbacConditionEvaluator.NAMESPACE_ENV }

    /**
     * 当前请求上下文绑定的授权模型（无空间上下文 → RBAC）
     */
    open fun currentModel(): AuthzModelTypeEnum =
        spaceModelResolver.resolve(RequestContext.getSpaceId())

    /**
     * 单权限检查（按当前空间绑定模型路由）
     */
    open fun hasPermission(userId: Long, permissionCode: String): Boolean {
        if (currentModel() == AuthzModelTypeEnum.RBAC) {
            return permissionCheckService.hasPermission(userId, permissionCode)
        }
        val decision = policyDecisionService.decide(
            buildRequest(userId, permissionCode, ResourceDescriptor(type = RESOURCE_TYPE_API))
        )
        return decision.value == AuthorizationDecision.DecisionValue.PERMIT
    }

    /**
     * 资源级检查（Spring Security hasPermission 表达式入口）：
     * ABAC/ACL 空间把资源类型与 uuid 带进判定请求（ACL 按资源定位条目）
     */
    open fun hasResourcePermission(
        userId: Long,
        action: String,
        resourceType: String,
        resourceUuid: String?,
    ): Boolean {
        if (currentModel() == AuthzModelTypeEnum.RBAC) {
            return permissionCheckService.hasPermission(userId, action)
        }
        val decision = policyDecisionService.decide(
            buildRequest(
                userId, action,
                ResourceDescriptor(type = resourceType, uuid = resourceUuid),
            )
        )
        return decision.value == AuthorizationDecision.DecisionValue.PERMIT
    }

    /**
     * 组装判定请求：两段式——先构建骨架请求供贡献者取上下文，
     * 再合并 subject/env 命名空间属性
     */
    private fun buildRequest(userId: Long, permissionCode: String, resource: ResourceDescriptor): AuthorizationRequest {
        val skeleton = AuthorizationRequest(
            tenantId = RequestContext.getTenantId(),
            spaceId = RequestContext.getSpaceId(),
            subject = SubjectDescriptor(userId = userId),
            action = permissionCode,
            resource = resource,
        )
        val subjectAttributes = subjectContributors
            .map { it.contribute(skeleton) }
            .reduceOrNull { acc, map -> acc + map } ?: emptyMap()
        val environment = environmentContributors
            .map { it.contribute(skeleton) }
            .reduceOrNull { acc, map -> acc + map } ?: emptyMap()
        return skeleton.copy(
            subject = skeleton.subject.copy(attributes = subjectAttributes),
            environment = environment,
        )
    }

    companion object {
        /** 动作级检查的资源类型占位（无具体资源上下文） */
        const val RESOURCE_TYPE_API = "api"
    }
}
