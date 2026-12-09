package net.uiam.authz.engine.budget

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.enums.RemediationTypeEnum
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor

class BehaviorBudgetServiceTest {

    private fun req(
        agentId: String,
        tool: String,
        budgets: Map<String, Any?>,
        bizRef: String? = null,
        amount: Number? = null
    ) = AuthorizationRequest(
        tenantId = 1L,
        spaceId = 1L,
        subject = SubjectDescriptor(userId = 10L),
        action = tool,
        resource = ResourceDescriptor(type = "mcp_tool", uuid = tool),
        environment = bizRef?.let { mapOf("biz_ref" to it) } ?: emptyMap(),
        agent = mapOf("agent_id" to agentId, "tool_name" to tool, "budgets" to budgets),
        actionArgs = amount?.let { mapOf("amount" to it) } ?: emptyMap()
    )

    @Test
    fun `rate_limit escalates soft limit to APPROVAL_REQUIRED and blocks hard limit with BUDGET_EXCEEDED`() {
        val svc = BehaviorBudgetService(null)
        val budgets = mapOf("rate_limit" to mapOf("max_requests" to 2, "soft_limit" to 1, "window_seconds" to 60))

        assertNull(svc.evaluateAndConsume(req("ag-rate", "send_msg", budgets), AuthzModelTypeEnum.RBAC))

        val soft = svc.evaluateAndConsume(req("ag-rate", "send_msg", budgets), AuthzModelTypeEnum.RBAC)
        assertNotNull(soft)
        assertEquals(RemediationTypeEnum.APPROVAL_REQUIRED, soft?.remediation)

        // 不带 soft_limit 再测硬上限
        val hardOnly = mapOf("rate_limit" to mapOf("max_requests" to 1, "window_seconds" to 60))
        val hard = svc.evaluateAndConsume(req("ag-rate", "send_msg", hardOnly), AuthzModelTypeEnum.RBAC)
        assertNotNull(hard)
        assertEquals(RemediationTypeEnum.BUDGET_EXCEEDED, hard?.remediation)
        assertEquals("RATE_LIMIT_EXCEEDED", hard?.reasonCode)
    }

    @Test
    fun `per_run_limit and spend_limit enforce biz_ref and cumulative amount bounds`() {
        val svc = BehaviorBudgetService(null)
        val budgets = mapOf(
            "per_run_limit" to mapOf("max_requests" to 2, "max_amount" to 500),
            "spend_limit" to mapOf("max_amount" to 600, "soft_amount" to 450)
        )

        assertNull(svc.evaluateAndConsume(req("ag-spend", "pay", budgets, bizRef = "run-1", amount = 200), AuthzModelTypeEnum.RBAC))
        assertNull(svc.evaluateAndConsume(req("ag-spend", "pay", budgets, bizRef = "run-1", amount = 200), AuthzModelTypeEnum.RBAC))

        val runExceeded = svc.evaluateAndConsume(req("ag-spend", "pay", budgets, bizRef = "run-1", amount = 50), AuthzModelTypeEnum.RBAC)
        assertEquals(RemediationTypeEnum.BUDGET_EXCEEDED, runExceeded?.remediation)
        assertEquals("PER_RUN_LIMIT_EXCEEDED", runExceeded?.reasonCode)

        val softSpend = svc.evaluateAndConsume(req("ag-spend", "pay", budgets, bizRef = "run-2", amount = 100), AuthzModelTypeEnum.RBAC)
        assertEquals(RemediationTypeEnum.APPROVAL_REQUIRED, softSpend?.remediation)

        val hardSpend = svc.evaluateAndConsume(req("ag-spend", "pay", budgets, bizRef = "run-2", amount = 300), AuthzModelTypeEnum.RBAC)
        assertEquals(RemediationTypeEnum.BUDGET_EXCEEDED, hardSpend?.remediation)
        assertEquals("SPEND_LIMIT_EXCEEDED", hardSpend?.reasonCode)
    }
}
