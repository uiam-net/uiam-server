package net.uiam.authz.engine

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.stereotype.Service
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.enums.RemediationTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationModel
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.engine.budget.BehaviorBudgetService
import net.uiam.authz.service.IPolicyDecisionService

/**
 * 授权判定服务实现（多模型权限系统唯一判定入口）
 *
 * 按 `request.spaceId` 经 [SpaceModelResolver] 解析生效模型，路由到对应
 * [AuthorizationModel]。模型未注册（数据脏/新枚举未部署实现）一律 fail-closed
 * 返回 DENY 并 error 日志，绝不抛异常。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Service
open class PolicyDecisionServiceImpl(
    models: List<AuthorizationModel>,
    private val spaceModelResolver: SpaceModelResolver,
    private val behaviorBudgetServiceProvider: ObjectProvider<BehaviorBudgetService>? = null,
) : IPolicyDecisionService {

    private val logger = LoggerFactory.getLogger(PolicyDecisionServiceImpl::class.java)

    /** 模型路由索引：Spring 注入全部 AuthorizationModel bean，按 type() 建索引 */
    private val modelIndex: Map<AuthzModelTypeEnum, AuthorizationModel> =
        models.associateBy { it.type() }

    init {
        // associateBy 对重复 key 静默取后者——两个实现声明同一 type() 会无声遮蔽，
        // 启动期 fail-loud 优于运行期难排查的路由错乱
        val duplicated = models.groupBy { it.type() }.filterValues { it.size > 1 }.keys
        check(duplicated.isEmpty()) {
            "AuthorizationModel type 冲突，一个类型只允许一个实现: $duplicated"
        }
    }

    override fun decide(request: AuthorizationRequest): AuthorizationDecision {
        // Layer 1：Agent Boundary 天花板与 L0_READONLY 写保护（只严不宽）
        evaluateAgentBoundaryLayer(request)?.let { return it }

        val modelType = spaceModelResolver.resolve(request.spaceId)
        val model = modelIndex[modelType]
        if (model == null) {
            logger.error(
                "生效模型无注册实现（fail-closed 拒绝）: spaceId={}, model={}, action={}",
                request.spaceId, modelType, request.action
            )
            return AuthorizationDecision.deny(
                model = null,
                reason = "授权模型 ${modelType.code} 未注册实现",
                reasonCode = "MODEL_NOT_REGISTERED",
            )
        }

        // Layer 2：ABAC 叠加护栏（Agent/委托/工具动作上下文下，RBAC/ACL 模式下同样叠加评估 ABAC 拒绝与动作审批策略）
        val hasAgentOrActionContext = request.agent.isNotEmpty() ||
            request.delegation.isNotEmpty() ||
            request.actionArgs.isNotEmpty() ||
            request.explicitAuthorities != null
        if (hasAgentOrActionContext && modelType != AuthzModelTypeEnum.ABAC && request.tenantId != null) {
            val abacModel = modelIndex[AuthzModelTypeEnum.ABAC]
            if (abacModel != null) {
                val overlay = abacModel.evaluate(request)
                if (overlay.value == AuthorizationDecision.DecisionValue.DENY &&
                    (overlay.remediation == RemediationTypeEnum.APPROVAL_REQUIRED ||
                        overlay.matchedPolicyUuid != null)
                ) {
                    return overlay.copy(model = AuthzModelTypeEnum.ABAC)
                }
            }
        }

        // Layer 3：主模型基线（RBAC / ABAC / ACL）
        val baseline = model.evaluate(request).copy(model = modelType)
        if (baseline.value == AuthorizationDecision.DecisionValue.PERMIT) {
            // L1_SUPERVISED 写操作强制人审（ADR-1，置于显式 DENY 之后，避免覆盖策略拒绝）
            evaluateSupervisedWriteEscalation(request, modelType)?.let { return it }
            val budgetSvc = runCatching { behaviorBudgetServiceProvider?.ifAvailable }.getOrNull()
            budgetSvc?.evaluateAndConsume(request, modelType)?.let { return it }
        }
        return baseline
    }

    /**
     * Layer 1：Agent Boundary 与自主度兜底（从 request.agent 提取）。
     */
    private fun evaluateAgentBoundaryLayer(request: AuthorizationRequest): AuthorizationDecision? {
        if (request.agent.isEmpty()) return null
        val toolOrAction = request.agent["tool_name"]?.toString()?.takeIf { it.isNotBlank() } ?: request.action
        val deniedPatterns = extractPatterns(request.agent["denied_actions"])
        if (matchesAnyPattern(toolOrAction, deniedPatterns) || matchesAnyPattern(request.action, deniedPatterns)) {
            return AuthorizationDecision.deny(
                model = null,
                reason = "命中 Agent 行为边界禁止动作: $toolOrAction",
                reasonCode = "BOUNDARY_ACTION_DENIED",
            )
        }
        val autonomy = request.agent["autonomy_level"]?.toString()?.trim()?.uppercase()
        if (autonomy == "L0_READONLY" && isLikelyMutatingAction(toolOrAction)) {
            return AuthorizationDecision.deny(
                model = null,
                reason = "数字员工自主度为 L0_READONLY，禁止写动作: $toolOrAction",
                reasonCode = "AGENT_AUTONOMY_READONLY",
            )
        }
        val approvalPatterns = extractPatterns(request.agent["requires_approval_for"])
        if (matchesAnyPattern(toolOrAction, approvalPatterns) || matchesAnyPattern(request.action, approvalPatterns)) {
            return AuthorizationDecision.requireApproval(
                model = null,
                reason = "命中 Agent 行为边界审批动作: $toolOrAction",
            )
        }
        return null
    }

    private fun evaluateSupervisedWriteEscalation(
        request: AuthorizationRequest,
        modelType: AuthzModelTypeEnum
    ): AuthorizationDecision? {
        if (request.agent.isEmpty()) return null
        val autonomy = request.agent["autonomy_level"]?.toString()?.trim()?.uppercase()
        if (autonomy != "L1_SUPERVISED") return null
        val toolOrAction = request.agent["tool_name"]?.toString()?.takeIf { it.isNotBlank() } ?: request.action
        if (isLikelyMutatingAction(toolOrAction) || isLikelyMutatingAction(request.action)) {
            return AuthorizationDecision.requireApproval(
                model = modelType,
                reason = "数字员工自主度为 L1_SUPERVISED，写动作强制转人工审批: $toolOrAction",
                reasonCode = "AGENT_AUTONOMY_APPROVAL_REQUIRED",
            )
        }
        return null
    }

    private fun extractPatterns(raw: Any?): Set<String> = when (raw) {
        is Collection<*> -> raw.mapNotNull { it?.toString()?.trim()?.takeIf { s -> s.isNotEmpty() } }.toSet()
        else -> emptySet()
    }

    private fun matchesAnyPattern(target: String, patterns: Set<String>): Boolean {
        for (pattern in patterns) {
            if (pattern == "*") return true
            if (pattern.equals(target, ignoreCase = true)) return true
            if (pattern.endsWith("*") && target.startsWith(pattern.dropLast(1), ignoreCase = true)) return true
        }
        return false
    }

    private fun isLikelyMutatingAction(actionName: String): Boolean {
        val lower = actionName.trim().lowercase()
        return MUTATING_PREFIXES.any { lower.startsWith(it) || lower.contains(":$it") || lower.contains("_$it") }
    }

    companion object {
        private val MUTATING_PREFIXES = setOf(
            "create", "update", "delete", "remove", "write", "put", "post", "patch",
            "execute", "run", "restart", "refund", "transfer", "approve", "grant", "revoke", "send"
        )
    }
}
