package net.uiam.authz.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.domain.req.AuthzDecisionCheckReq
import net.uiam.authz.domain.resp.AuthorizationDecisionResp
import net.uiam.authz.engine.abac.AbacConditionEvaluator
import net.uiam.authz.engine.abac.AttributeContributor
import net.uiam.authz.service.IPolicyDecisionService
import net.uiam.core.context.RequestContext

/**
 * 管理端 - 授权判定调试 Controller（多模型权限系统）
 *
 * 以当前登录者为主体对给定动作/资源做一次判定并返回解释。
 * **仅用于管理面排查与解释，不作为业务放行通道**（业务判定走进程内
 * `IPolicyDecisionService`）。
 *
 * 路径前缀：/admv1/authz
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Tag(name = "🔍 授权判定调试", description = "按 space 绑定模型做判定并返回解释")
@RestController("authzDecisionController")
@RequestMapping("/admv1/authz")
class AuthzDecisionController(
    private val policyDecisionService: IPolicyDecisionService,
    contributors: List<AttributeContributor>,
) {

    private val subjectContributors =
        contributors.filter { it.namespace() == AbacConditionEvaluator.NAMESPACE_SUBJECT }
    private val environmentContributors =
        contributors.filter { it.namespace() == AbacConditionEvaluator.NAMESPACE_ENV }

    @Operation(summary = "执行一次授权判定（当前用户为主体）")
    @PostMapping("/decisions")
    @Audited(module = "授权判定调试", action = AuditActionEnum.READ)
    @RequiresPermission(value = ["tenant:permission:view"])
    fun decide(@Valid @RequestBody req: AuthzDecisionCheckReq): AuthorizationDecisionResp {
        val userId = RequestContext.requireUserId()
        val skeleton = AuthorizationRequest(
            tenantId = RequestContext.getTenantId(),
            spaceId = RequestContext.getSpaceId(),
            subject = SubjectDescriptor(userId = userId),
            action = req.action,
            resource = ResourceDescriptor(
                type = req.resourceType ?: "api",
                uuid = req.resourceUuid,
            ),
        )
        val subjectAttributes = subjectContributors
            .map { it.contribute(skeleton) }
            .reduceOrNull { acc, map -> acc + map } ?: emptyMap()
        val environment = environmentContributors
            .map { it.contribute(skeleton) }
            .reduceOrNull { acc, map -> acc + map } ?: emptyMap()

        val decision = policyDecisionService.decide(
            skeleton.copy(
                subject = skeleton.subject.copy(attributes = subjectAttributes),
                environment = environment,
            )
        )
        return toResp(decision)
    }

    private fun toResp(decision: AuthorizationDecision): AuthorizationDecisionResp {
        return AuthorizationDecisionResp(
            decision = decision.value.name,
            // fail-closed（模型未注册）时 model 为 null，如实输出
            model = decision.model?.code,
            reason = decision.reason,
            matchedPolicyUuid = decision.matchedPolicyUuid,
        )
    }
}
