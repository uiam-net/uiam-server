package net.uiam.authz.service

import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.entity.AbacPolicyEntity
import net.uiam.authz.domain.req.BindAuthzModelReq
import net.uiam.authz.repository.AbacPolicyRepository
import net.uiam.authz.repository.AclEntryRepository
import net.uiam.authz.repository.SpaceAuthzModelRepository
import net.uiam.authz.service.impl.AuthzModelBindingServiceImpl
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.repository.SpaceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 模型切换预检（dry-run）测试：就绪度计数与 fail-closed 警示文案。
 */
class AuthzModelBindingPreviewTest {

    private val spaceRepository: SpaceRepository = Mockito.mock(SpaceRepository::class.java)
    private val spaceAuthzModelRepository: SpaceAuthzModelRepository =
        Mockito.mock(SpaceAuthzModelRepository::class.java)
    private val abacPolicyRepository: AbacPolicyRepository = Mockito.mock(AbacPolicyRepository::class.java)
    private val aclEntryRepository: AclEntryRepository = Mockito.mock(AclEntryRepository::class.java)
    private val spaceModelResolver: net.uiam.authz.engine.SpaceModelResolver =
        Mockito.mock(net.uiam.authz.engine.SpaceModelResolver::class.java)

    private val service = AuthzModelBindingServiceImpl(
        spaceRepository, spaceAuthzModelRepository, spaceModelResolver,
        abacPolicyRepository, aclEntryRepository,
    )

    @BeforeEach
    fun setUpContext() {
        RequestContext.setTenant(7L, "t7")
        RequestContext.setUserId(42L)
        Mockito.`when`(spaceRepository.findSpaceByUuid("u9")).thenReturn(
            SpaceEntity(id = 9L, uuid = "u9", code = "s9", name = "Space 9")
        )
    }

    @AfterEach
    fun clearContext() {
        RequestContext.clear()
    }

    private fun preview(target: String) = service.preview("u9", BindAuthzModelReq(model = target))

    @Test
    fun `unsupported target model is rejected`() {
        val ex = runCatching { preview("graph") }.exceptionOrNull()

        assertTrue(ex is ProblemException && ex.code == ErrorCodeEnum.AUTHZ_MODEL_UNSUPPORTED.problemCode)
    }

    @Test
    fun `same model reports not switching with neutral notice`() {
        Mockito.`when`(spaceAuthzModelRepository.findAuthzModelBySpaceId(9L)).thenReturn("rbac")

        val resp = preview("rbac")

        assertEquals(false, resp.switching)
        assertTrue(resp.notices.single().contains("一致"))
    }

    @Test
    fun `switch to abac with zero policies warns fail closed`() {
        Mockito.`when`(spaceAuthzModelRepository.findAuthzModelBySpaceId(9L)).thenReturn("rbac")
        Mockito.`when`(abacPolicyRepository.findActivePolicies(7L, 9L)).thenReturn(emptyList())
        Mockito.`when`(aclEntryRepository.countActiveEntries(7L, 9L)).thenReturn(0)

        val resp = preview("abac")

        assertEquals(true, resp.switching)
        assertEquals(0, resp.abacPolicyCount)
        assertTrue(resp.notices.any { it.contains("fail-closed") && it.contains("警告") })
    }

    @Test
    fun `switch to abac with policies reports readiness and semantic change`() {
        Mockito.`when`(spaceAuthzModelRepository.findAuthzModelBySpaceId(9L)).thenReturn("rbac")
        Mockito.`when`(abacPolicyRepository.findActivePolicies(7L, 9L)).thenReturn(listOf(AbacPolicyEntity()))
        Mockito.`when`(aclEntryRepository.countActiveEntries(7L, 9L)).thenReturn(3)

        val resp = preview("abac")

        assertEquals(1, resp.abacPolicyCount)
        assertTrue(resp.notices.any { it.contains("1 条启用的 ABAC 策略") })
        assertTrue(resp.notices.any { it.contains("authorities 快路径") })
    }

    @Test
    fun `switch to acl reports entry counts and per resource semantics`() {
        Mockito.`when`(spaceAuthzModelRepository.findAuthzModelBySpaceId(9L)).thenReturn("abac")
        Mockito.`when`(abacPolicyRepository.findActivePolicies(7L, 9L)).thenReturn(emptyList())
        Mockito.`when`(aclEntryRepository.countActiveEntries(7L, 9L)).thenReturn(5)

        val resp = preview("acl")

        assertEquals(5, resp.aclEntryCount)
        assertTrue(resp.notices.any { it.contains("按资源定位") })
    }

    @Test
    fun `switch back to rbac notes preserved policies stop judging`() {
        Mockito.`when`(spaceAuthzModelRepository.findAuthzModelBySpaceId(9L)).thenReturn("abac")

        val resp = preview("rbac")

        assertTrue(resp.notices.any { it.contains("保留但不参与判定") })
    }
}
