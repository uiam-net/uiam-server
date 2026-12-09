package net.uiam.authz.engine

import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationModel
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor

/**
 * 授权判定服务路由测试（多模型权限系统 Task 9）
 */
class PolicyDecisionServiceImplTest {

    /** 记录调用的 fake 模型 */
    private class FakeModel(private val modelType: AuthzModelTypeEnum) : AuthorizationModel {
        var calls = 0
        var lastRequest: AuthorizationRequest? = null
        var nextDecision: AuthorizationDecision =
            AuthorizationDecision(AuthorizationDecision.DecisionValue.PERMIT, modelType, "fake")

        override fun type() = modelType

        override fun evaluate(request: AuthorizationRequest): AuthorizationDecision {
            calls++
            lastRequest = request
            return nextDecision
        }
    }

    private val rbac = FakeModel(AuthzModelTypeEnum.RBAC)
    private val abac = FakeModel(AuthzModelTypeEnum.ABAC)
    private val resolver = Mockito.mock(SpaceModelResolver::class.java)

    private fun request(spaceId: Long? = 9L) = AuthorizationRequest(
        tenantId = 7L,
        spaceId = spaceId,
        subject = SubjectDescriptor(userId = 42L),
        action = "doc:read",
        resource = ResourceDescriptor(type = "document", uuid = "u-1"),
    )

    @Test
    fun `routes to the bound model only`() {
        val service = PolicyDecisionServiceImpl(listOf(rbac, abac), resolver)
        Mockito.`when`(resolver.resolve(9L)).thenReturn(AuthzModelTypeEnum.ABAC)

        val decision = service.decide(request())

        assertEquals(AuthorizationDecision.DecisionValue.PERMIT, decision.value)
        assertEquals(AuthzModelTypeEnum.ABAC, decision.model)
        assertEquals(1, abac.calls)
        assertEquals(0, rbac.calls)
    }

    @Test
    fun `routes rbac bound space to rbac model`() {
        val service = PolicyDecisionServiceImpl(listOf(rbac, abac), resolver)
        Mockito.`when`(resolver.resolve(9L)).thenReturn(AuthzModelTypeEnum.RBAC)

        service.decide(request())

        assertEquals(1, rbac.calls)
        assertEquals(0, abac.calls)
    }

    @Test
    fun `unregistered model fails closed with deny`() {
        val service = PolicyDecisionServiceImpl(listOf(rbac), resolver)
        Mockito.`when`(resolver.resolve(9L)).thenReturn(AuthzModelTypeEnum.ABAC)

        val decision = service.decide(request())

        assertEquals(AuthorizationDecision.DecisionValue.DENY, decision.value)
        assertTrue(decision.reason!!.contains("未注册"))
        assertEquals(0, rbac.calls)
    }

    @Test
    fun `model implementation is invoked with original request`() {
        val service = PolicyDecisionServiceImpl(listOf(rbac, abac), resolver)
        Mockito.`when`(resolver.resolve(9L)).thenReturn(AuthzModelTypeEnum.ABAC)
        val req = request()

        service.decide(req)

        assertEquals(req, abac.lastRequest)
    }
}
