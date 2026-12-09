package net.uiam.authz.engine.acl

import java.time.LocalDateTime
import kotlin.test.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.entity.AclEntryEntity
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.repository.AclEntryRepository

/**
 * ACL 授权模型测试（多模型权限系统 Task 8）
 */
class AclAuthorizationModelTest {

    private val repository: AclEntryRepository = Mockito.mock(AclEntryRepository::class.java)
    private val model = AclAuthorizationModel(repository)

    private val now = LocalDateTime.now()

    private fun request(
        userId: Long = 42L,
        resourceUuid: String? = "u-doc-1",
        subjectAttrs: Map<String, Any?> = emptyMap(),
    ) = AuthorizationRequest(
        tenantId = 7L,
        spaceId = 9L,
        subject = SubjectDescriptor(userId = userId, attributes = subjectAttrs),
        action = "doc:read",
        resource = ResourceDescriptor(type = "document", uuid = resourceUuid),
    )

    private fun entry(
        effect: String = "PERMIT",
        action: String = "doc:read",
        subjectType: String = "USER",
        subjectId: Long = 42L,
        expiresAt: LocalDateTime? = null,
        uuid: String = "u-entry-1",
    ) = AclEntryEntity(
        id = 1L, uuid = uuid, tenantId = 7L, spaceId = 9L,
        resourceType = "document", resourceUuid = "u-doc-1",
        subjectType = subjectType, subjectId = subjectId,
        action = action, effect = effect, expiresAt = expiresAt,
    )

    private fun stub(vararg entries: AclEntryEntity) {
        Mockito.`when`(repository.findActiveEntries(7L, 9L, "document", "u-doc-1"))
            .thenReturn(entries.toList())
    }

    @Test
    fun `user entry permits`() {
        stub(entry())
        val decision = model.evaluate(request())
        assertEquals(AuthorizationDecision.DecisionValue.PERMIT, decision.value)
        assertEquals(AuthzModelTypeEnum.ACL, decision.model)
        assertEquals("u-entry-1", decision.matchedPolicyUuid)
    }

    @Test
    fun `machine entry matches by user id`() {
        stub(entry(subjectType = "MACHINE"))
        assertEquals(
            AuthorizationDecision.DecisionValue.PERMIT,
            model.evaluate(request()).value,
        )
    }

    @Test
    fun `organization entry matches via subject attributes`() {
        stub(entry(subjectType = "ORGANIZATION", subjectId = 500L))
        assertEquals(
            AuthorizationDecision.DecisionValue.PERMIT,
            model.evaluate(
                request(subjectAttrs = mapOf("organizationIds" to listOf(500L, 501L)))
            ).value,
        )
    }

    @Test
    fun `organization entry misses without attribute`() {
        stub(entry(subjectType = "ORGANIZATION", subjectId = 500L))
        assertEquals(
            AuthorizationDecision.DecisionValue.NOT_APPLICABLE,
            model.evaluate(request()).value,
        )
    }

    @Test
    fun `other user entry misses`() {
        stub(entry(subjectId = 999L))
        assertEquals(
            AuthorizationDecision.DecisionValue.NOT_APPLICABLE,
            model.evaluate(request()).value,
        )
    }

    @Test
    fun `expired entry is skipped`() {
        stub(entry(expiresAt = now.minusHours(1)))
        assertEquals(
            AuthorizationDecision.DecisionValue.NOT_APPLICABLE,
            model.evaluate(request()).value,
        )
    }

    @Test
    fun `future expiry entry permits`() {
        stub(entry(expiresAt = now.plusHours(1)))
        assertEquals(
            AuthorizationDecision.DecisionValue.PERMIT,
            model.evaluate(request()).value,
        )
    }

    @Test
    fun `deny overrides permit`() {
        stub(entry(effect = "PERMIT", uuid = "u-permit"), entry(effect = "DENY", uuid = "u-deny"))
        val decision = model.evaluate(request())
        assertEquals(AuthorizationDecision.DecisionValue.DENY, decision.value)
        assertEquals("u-deny", decision.matchedPolicyUuid)
    }

    @Test
    fun `wildcard action matches`() {
        stub(entry(action = "doc:*"))
        assertEquals(
            AuthorizationDecision.DecisionValue.PERMIT,
            model.evaluate(request()).value,
        )
    }

    @Test
    fun `null resource uuid yields not applicable without repository call`() {
        val decision = model.evaluate(request(resourceUuid = null))
        assertEquals(AuthorizationDecision.DecisionValue.NOT_APPLICABLE, decision.value)
        Mockito.verifyNoInteractions(repository)
    }
}
