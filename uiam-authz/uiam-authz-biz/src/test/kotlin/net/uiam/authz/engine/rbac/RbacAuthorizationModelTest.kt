package net.uiam.authz.engine.rbac

import kotlin.test.assertEquals
import kotlin.test.assertNull
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.service.PermissionCheckService

/**
 * RBAC 授权模型（适配器）测试（多模型权限系统 Task 8）
 */
class RbacAuthorizationModelTest {

    private val permissionCheckService: PermissionCheckService =
        Mockito.mock(PermissionCheckService::class.java)
    private val model = RbacAuthorizationModel(permissionCheckService)

    private fun request(action: String = "doc:read") = AuthorizationRequest(
        tenantId = 7L,
        spaceId = 9L,
        subject = SubjectDescriptor(userId = 42L),
        action = action,
        resource = ResourceDescriptor(type = "api"),
    )

    @Test
    fun `delegates to permission check service on hit`() {
        Mockito.`when`(permissionCheckService.hasPermission(42L, "doc:read")).thenReturn(true)
        val decision = model.evaluate(request())
        assertEquals(AuthorizationDecision.DecisionValue.PERMIT, decision.value)
        assertNull(decision.matchedPolicyUuid, "RBAC 两值语义，无策略 uuid")
    }

    @Test
    fun `delegates to permission check service on miss`() {
        Mockito.`when`(permissionCheckService.hasPermission(42L, "doc:read")).thenReturn(false)
        val decision = model.evaluate(request())
        assertEquals(AuthorizationDecision.DecisionValue.DENY, decision.value)
    }

    @Test
    fun `never returns not applicable`() {
        Mockito.`when`(permissionCheckService.hasPermission(42L, "anything")).thenReturn(false)
        val decision = model.evaluate(request(action = "anything"))
        assertEquals(
            decision.value in setOf(
                AuthorizationDecision.DecisionValue.PERMIT,
                AuthorizationDecision.DecisionValue.DENY,
            ),
            true,
        )
    }
}
