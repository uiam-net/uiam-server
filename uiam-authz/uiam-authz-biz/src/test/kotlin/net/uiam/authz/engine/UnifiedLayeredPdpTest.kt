package net.uiam.authz.engine

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import net.uiam.authz.domain.entity.AbacPolicyEntity
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.enums.PolicyEffectEnum
import net.uiam.authz.domain.enums.RemediationTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.engine.abac.AbacAuthorizationModel
import net.uiam.authz.engine.abac.AbacConditionEvaluator
import net.uiam.authz.engine.rbac.RbacAuthorizationModel
import net.uiam.authz.repository.AbacPolicyRepository
import net.uiam.authz.service.PermissionCheckService

class UnifiedLayeredPdpTest {

    private val permissionCheckService = Mockito.mock(PermissionCheckService::class.java)
    private val abacPolicyRepository = Mockito.mock(AbacPolicyRepository::class.java)
    private val spaceModelResolver = Mockito.mock(SpaceModelResolver::class.java)
    private val conditionEvaluator = AbacConditionEvaluator()
    private val rbacModel = RbacAuthorizationModel(permissionCheckService)
    private val abacModel = AbacAuthorizationModel(abacPolicyRepository, conditionEvaluator)
    private val pdp = PolicyDecisionServiceImpl(listOf(rbacModel, abacModel), spaceModelResolver)

    private fun baseRequest(
        action: String = "tool:refund:execute",
        agent: Map<String, Any?> = emptyMap(),
        delegation: Map<String, Any?> = emptyMap(),
        actionArgs: Map<String, Any?> = emptyMap(),
        explicitAuthorities: Collection<String>? = listOf("PERM_tool:refund:execute")
    ) = AuthorizationRequest(
        tenantId = 1L,
        spaceId = 10L,
        subject = SubjectDescriptor(userId = 100L),
        action = action,
        resource = ResourceDescriptor(type = "mcp_tool", uuid = "refund_order"),
        agent = agent,
        delegation = delegation,
        actionArgs = actionArgs,
        explicitAuthorities = explicitAuthorities
    )

    @Test
    fun `Layer 1 agent boundary blocks denied_actions and L0_READONLY mutating calls`() {
        `when`(spaceModelResolver.resolve(10L)).thenReturn(AuthzModelTypeEnum.RBAC)

        val denied = pdp.decide(
            baseRequest(agent = mapOf("tool_name" to "delete_customer", "denied_actions" to setOf("delete_*")))
        )
        assertEquals(RemediationTypeEnum.DENY, denied.remediation)
        assertEquals("BOUNDARY_ACTION_DENIED", denied.reasonCode)

        val readOnlyDenied = pdp.decide(
            baseRequest(agent = mapOf("tool_name" to "refund_order", "autonomy_level" to "L0_READONLY"))
        )
        assertEquals(RemediationTypeEnum.DENY, readOnlyDenied.remediation)
        assertEquals("AGENT_AUTONOMY_READONLY", readOnlyDenied.reasonCode)

        val supervisedApproval = pdp.decide(
            baseRequest(agent = mapOf("tool_name" to "refund_order", "autonomy_level" to "L1_SUPERVISED"))
        )
        assertEquals(RemediationTypeEnum.APPROVAL_REQUIRED, supervisedApproval.remediation)
        assertEquals("AGENT_AUTONOMY_APPROVAL_REQUIRED", supervisedApproval.reasonCode)
    }

    @Test
    fun `Layer 2 ABAC overlay evaluates action args and delegation depth even when Space uses RBAC`() {
        `when`(spaceModelResolver.resolve(10L)).thenReturn(AuthzModelTypeEnum.RBAC)
        `when`(abacPolicyRepository.findActivePolicies(1L, 10L)).thenReturn(
            listOf(
                AbacPolicyEntity(
                    uuid = "pol-approval-1",
                    name = "大额退款需人审",
                    effect = PolicyEffectEnum.REQUIRE_APPROVAL.name,
                    resourceType = "mcp_tool",
                    action = "tool:refund:*",
                    condition = "agent.autonomy_level == 'L2_BOUNDED' && action.args.amount > 10000"
                ),
                AbacPolicyEntity(
                    uuid = "pol-deny-depth",
                    name = "禁止深层委托",
                    effect = PolicyEffectEnum.DENY.name,
                    resourceType = "mcp_tool",
                    action = "*",
                    condition = "delegation.depth > 2"
                )
            )
        )

        // 1. 小额退款且深度=1（L2_BOUNDED 限额内自主）：ABAC 护栏未触发拦截 → 走 Layer 3 RBAC 基线放行
        val smallDecision = pdp.decide(
            baseRequest(
                agent = mapOf("autonomy_level" to "L2_BOUNDED"),
                delegation = mapOf("depth" to 1),
                actionArgs = mapOf("amount" to 500)
            )
        )
        assertEquals(AuthorizationDecision.DecisionValue.PERMIT, smallDecision.value)
        assertEquals(RemediationTypeEnum.ALLOW, smallDecision.remediation)

        // 2. 大额退款：触发 REQUIRE_APPROVAL → 返回 APPROVAL_REQUIRED
        val largeDecision = pdp.decide(
            baseRequest(
                agent = mapOf("autonomy_level" to "L2_BOUNDED"),
                delegation = mapOf("depth" to 1),
                actionArgs = mapOf("amount" to 50000)
            )
        )
        assertEquals(RemediationTypeEnum.APPROVAL_REQUIRED, largeDecision.remediation)
        assertEquals("APPROVAL_REQUIRED", largeDecision.reasonCode)

        // 3. 委托深度>2：触发 ABAC DENY（优先于审批和 RBAC）
        val deepDecision = pdp.decide(
            baseRequest(
                agent = mapOf("autonomy_level" to "L1_SUPERVISED"),
                delegation = mapOf("depth" to 3),
                actionArgs = mapOf("amount" to 50000)
            )
        )
        assertEquals(RemediationTypeEnum.DENY, deepDecision.remediation)
        assertEquals("ABAC_POLICY_DENIED", deepDecision.reasonCode)
    }
}
