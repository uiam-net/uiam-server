package net.uiam.authz.service

import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.cache.concurrent.ConcurrentMapCacheManager
import net.uiam.authz.domain.req.CreateAbacPolicyReq
import net.uiam.authz.engine.abac.AbacConditionEvaluator
import net.uiam.authz.repository.AbacPolicyRepository
import net.uiam.authz.repository.SpaceAuthzModelRepository
import net.uiam.authz.service.impl.AbacPolicyServiceImpl
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * ABAC 策略管理服务校验测试（多模型权限系统 Task 11）
 */
class AbacPolicyServiceValidationTest {

    private val repository: AbacPolicyRepository = Mockito.mock(AbacPolicyRepository::class.java)
    private val spaceRepository: SpaceAuthzModelRepository =
        Mockito.mock(SpaceAuthzModelRepository::class.java)
    private val cacheManager = ConcurrentMapCacheManager()
    private val evaluator = AbacConditionEvaluator()

    private val service = AbacPolicyServiceImpl(
        abacPolicyRepository = repository,
        spaceAuthzModelRepository = spaceRepository,
        conditionEvaluator = evaluator,
        cacheManager = cacheManager,
        spaceRepository = Mockito.mock(net.uiam.core.repository.SpaceRepository::class.java),
    )

    @BeforeEach
    fun setUpContext() {
        RequestContext.setTenant(7L, "t7")
        RequestContext.setSpaceId(9L)
        RequestContext.setUserId(42L)
    }

    @AfterEach
    fun clearContext() {
        RequestContext.clear()
    }

    private fun createReq(
        effect: String = "PERMIT",
        action: String = "doc:read",
        condition: String? = null,
        name: String = "p1",
    ) = CreateAbacPolicyReq(
        name = name, effect = effect, action = action, condition = condition,
    )

    @Test
    fun `invalid effect is rejected`() {
        val ex = runCatching { service.create(createReq(effect = "ALLOW")) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ABAC_POLICY_CONDITION_INVALID.problemCode)
    }

    @Test
    fun `invalid condition expression is rejected`() {
        val ex = runCatching { service.create(createReq(condition = "T(java.lang.Runtime)")) }
            .exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ABAC_POLICY_CONDITION_INVALID.problemCode)
    }

    @Test
    fun `duplicated name in scope is rejected`() {
        Mockito.`when`(repository.countBySpaceAndName(7L, 9L, "p1")).thenReturn(1)

        val ex = runCatching { service.create(createReq()) }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.ABAC_POLICY_NAME_DUPLICATED.problemCode)
    }

    @Test
    fun `valid create inserts and returns resp`() {
        Mockito.`when`(repository.countBySpaceAndName(7L, 9L, "p1")).thenReturn(0)
        Mockito.`when`(repository.insert(anyPolicy())).thenAnswer { it.getArgument(0) }
        Mockito.`when`(spaceRepository.findSpaceUuidById(9L)).thenReturn("u-space-9")

        val resp = service.create(createReq(condition = "subject.department == 'finance'"))

        assertEquals("p1", resp.name)
        assertEquals("PERMIT", resp.effect)
        assertEquals("u-space-9", resp.space?.uuid)
    }

    @Test
    fun `validateCondition delegates to evaluator`() {
        assertTrue(service.validateCondition("subject.a == 'b'").isEmpty())
        assertTrue(service.validateCondition("===").isNotEmpty())
    }

    /** Mockito.any() 的 Kotlin 兜底（项目惯用写法，见 RolePrivilegeEventPublishTest） */
    private fun anyPolicy(): net.uiam.authz.domain.entity.AbacPolicyEntity =
        Mockito.any() ?: net.uiam.authz.domain.entity.AbacPolicyEntity()
}
