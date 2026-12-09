package net.uiam.authz.engine.abac

import kotlin.test.assertEquals
import kotlin.test.assertNull
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.entity.AbacPolicyEntity
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.repository.AbacPolicyRepository

/**
 * ABAC 授权模型测试（多模型权限系统 Task 8）
 */
class AbacAuthorizationModelTest {

    private val repository: AbacPolicyRepository = Mockito.mock(AbacPolicyRepository::class.java)
    private val evaluator = AbacConditionEvaluator()
    private val model = AbacAuthorizationModel(repository, evaluator)

    private fun request(action: String = "doc:read", resourceType: String = "document") =
        AuthorizationRequest(
            tenantId = 7L,
            spaceId = 9L,
            subject = SubjectDescriptor(userId = 42L, attributes = mapOf("department" to "finance")),
            action = action,
            resource = ResourceDescriptor(type = resourceType, uuid = "u-doc-1"),
        )

    private fun policy(
        effect: String,
        action: String = "doc:read",
        resourceType: String? = "document",
        condition: String? = null,
        name: String = "p",
    ) = AbacPolicyEntity(
        id = 1L, uuid = "u-policy-$name", tenantId = 7L, spaceId = 9L,
        name = name, effect = effect, action = action, resourceType = resourceType,
        condition = condition, enabled = true,
    )

    private fun stub(vararg policies: AbacPolicyEntity) {
        Mockito.`when`(repository.findActivePolicies(7L, 9L)).thenReturn(policies.toList())
    }

    @Test
    fun `permit when matching unconditional permit policy`() {
        stub(policy("PERMIT", name = "allow"))
        val decision = model.evaluate(request())
        assertEquals(AuthorizationDecision.DecisionValue.PERMIT, decision.value)
        assertEquals(AuthzModelTypeEnum.ABAC, decision.model)
        assertEquals("u-policy-allow", decision.matchedPolicyUuid)
    }

    @Test
    fun `action wildcard matches`() {
        stub(policy("PERMIT", action = "doc:*", name = "wild"))
        assertEquals(
            AuthorizationDecision.DecisionValue.PERMIT,
            model.evaluate(request(action = "doc:export")).value,
        )
    }

    @Test
    fun `non matching action yields not applicable`() {
        stub(policy("PERMIT", action = "doc:write"))
        val decision = model.evaluate(request(action = "doc:read"))
        assertEquals(AuthorizationDecision.DecisionValue.NOT_APPLICABLE, decision.value)
        assertNull(decision.matchedPolicyUuid)
    }

    @Test
    fun `resource type filter`() {
        stub(policy("PERMIT", resourceType = "spreadsheet"))
        assertEquals(
            AuthorizationDecision.DecisionValue.NOT_APPLICABLE,
            model.evaluate(request(resourceType = "document")).value,
        )
    }

    @Test
    fun `null resource type matches any resource`() {
        stub(policy("PERMIT", resourceType = null))
        assertEquals(
            AuthorizationDecision.DecisionValue.PERMIT,
            model.evaluate(request(resourceType = "anything")).value,
        )
    }

    @Test
    fun `condition not met skips policy`() {
        stub(policy("PERMIT", condition = "subject.department == 'it'"))
        assertEquals(
            AuthorizationDecision.DecisionValue.NOT_APPLICABLE,
            model.evaluate(request()).value,
        )
    }

    @Test
    fun `deny overrides permit regardless of order`() {
        stub(policy("PERMIT", name = "allow"), policy("DENY", name = "block"))
        val decision = model.evaluate(request())
        assertEquals(AuthorizationDecision.DecisionValue.DENY, decision.value)
        assertEquals("u-policy-block", decision.matchedPolicyUuid)

        stub(policy("DENY", name = "block2"), policy("PERMIT", name = "allow2"))
        val decision2 = model.evaluate(request())
        assertEquals(AuthorizationDecision.DecisionValue.DENY, decision2.value)
        assertEquals("u-policy-block2", decision2.matchedPolicyUuid)
    }

    @Test
    fun `no policies at all yields not applicable`() {
        stub()
        val decision = model.evaluate(request())
        assertEquals(AuthorizationDecision.DecisionValue.NOT_APPLICABLE, decision.value)
    }

    @Test
    fun `missing tenant yields not applicable without repository call`() {
        val decision = model.evaluate(request().copy(tenantId = null))
        assertEquals(AuthorizationDecision.DecisionValue.NOT_APPLICABLE, decision.value)
        Mockito.verifyNoInteractions(repository)
    }
}
