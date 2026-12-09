package net.uiam.authz.engine

import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.engine.abac.AbacConditionEvaluator
import net.uiam.authz.engine.abac.AttributeContributor
import net.uiam.authz.service.IPolicyDecisionService
import net.uiam.authz.service.PermissionCheckService
import net.uiam.core.context.RequestContext

/**
 * 模型路由权限检查器测试（多模型权限系统 Task 10）
 */
class ModelRoutedPermissionCheckerTest {

    private val resolver: SpaceModelResolver = Mockito.mock(SpaceModelResolver::class.java)
    private val permissionCheckService: PermissionCheckService =
        Mockito.mock(PermissionCheckService::class.java)

    /** 记录请求、按队列吐决策的 fake 判定服务（避开 Mockito.any() 的 Kotlin 非空坑） */
    private class FakeDecisionService : IPolicyDecisionService {
        val requests = mutableListOf<AuthorizationRequest>()
        val decisions = ArrayDeque<AuthorizationDecision>()
        override fun decide(request: AuthorizationRequest): AuthorizationDecision {
            requests.add(request)
            return decisions.removeFirst()
        }
    }

    /** 记录收到请求的 fake 贡献者 */
    private class RecordingContributor(private val ns: String) : AttributeContributor {
        var seen: AuthorizationRequest? = null
        override fun namespace() = ns
        override fun contribute(request: AuthorizationRequest): Map<String, Any?> {
            seen = request
            return if (ns == AbacConditionEvaluator.NAMESPACE_SUBJECT) {
                mapOf("username" to "alice", "organizationIds" to listOf(500L))
            } else {
                mapOf("now" to "2026-09-16T10:00+08:00")
            }
        }
    }

    private val decisionService = FakeDecisionService()
    private val subjectContributor = RecordingContributor(AbacConditionEvaluator.NAMESPACE_SUBJECT)
    private val envContributor = RecordingContributor(AbacConditionEvaluator.NAMESPACE_ENV)

    private val checker = ModelRoutedPermissionChecker(
        spaceModelResolver = resolver,
        policyDecisionService = decisionService,
        permissionCheckService = permissionCheckService,
        contributors = listOf(subjectContributor, envContributor),
    )

    @BeforeEach
    fun setUpContext() {
        RequestContext.setTenant(7L, "t7")
        RequestContext.setSpaceId(9L)
        RequestContext.setUsername("alice")
    }

    @AfterEach
    fun clearContext() {
        RequestContext.clearSpace()
        RequestContext.clear()
    }

    private fun enqueue(decision: AuthorizationDecision) {
        decisionService.decisions.addLast(decision)
    }

    @Test
    fun `rbac bound space delegates to legacy check service`() {
        Mockito.`when`(resolver.resolve(9L)).thenReturn(AuthzModelTypeEnum.RBAC)
        Mockito.`when`(permissionCheckService.hasPermission(42L, "doc:read")).thenReturn(true)

        assertTrue(checker.hasPermission(42L, "doc:read"))

        assertTrue(decisionService.requests.isEmpty(), "RBAC 路径不经决策引擎")
    }

    @Test
    fun `abac bound space routes through decision service`() {
        Mockito.`when`(resolver.resolve(9L)).thenReturn(AuthzModelTypeEnum.ABAC)
        enqueue(AuthorizationDecision(AuthorizationDecision.DecisionValue.PERMIT, AuthzModelTypeEnum.ABAC, "ok"))

        assertTrue(checker.hasPermission(42L, "doc:read"))

        enqueue(AuthorizationDecision(AuthorizationDecision.DecisionValue.DENY, AuthzModelTypeEnum.ABAC, "no"))
        assertFalse(checker.hasPermission(42L, "doc:read"))
    }

    @Test
    fun `not applicable decision projects to deny`() {
        Mockito.`when`(resolver.resolve(9L)).thenReturn(AuthzModelTypeEnum.ACL)
        enqueue(
            AuthorizationDecision(
                AuthorizationDecision.DecisionValue.NOT_APPLICABLE, AuthzModelTypeEnum.ACL, "none",
            )
        )

        assertFalse(checker.hasPermission(42L, "doc:read"))
    }

    @Test
    fun `contributors contribute into the decision request`() {
        Mockito.`when`(resolver.resolve(9L)).thenReturn(AuthzModelTypeEnum.ABAC)
        enqueue(AuthorizationDecision(AuthorizationDecision.DecisionValue.PERMIT, AuthzModelTypeEnum.ABAC, "ok"))

        checker.hasPermission(42L, "doc:read")

        val request = decisionService.requests.single()
        assertEquals("doc:read", request.action)
        assertEquals(7L, request.tenantId)
        assertEquals(9L, request.spaceId)
        assertEquals("alice", request.subject.attributes["username"])
        assertEquals(listOf(500L), request.subject.attributes["organizationIds"])
        assertEquals("2026-09-16T10:00+08:00", request.environment["now"])
        assertEquals(ModelRoutedPermissionChecker.RESOURCE_TYPE_API, request.resource.type)
    }

    @Test
    fun `currentModel reads from request context`() {
        Mockito.`when`(resolver.resolve(9L)).thenReturn(AuthzModelTypeEnum.ABAC)
        assertEquals(AuthzModelTypeEnum.ABAC, checker.currentModel())
    }
}
