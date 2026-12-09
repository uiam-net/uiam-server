package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 统一错误出口（R18 wave2 服务层）：ApplicationSpaceServiceImpl.grantAccess 的
 * 请求标识解析失败——applicationId 查不到（resource_not_found）、spaceId 查不到
 * （space_not_found）——必须是 ProblemException，不能是裸 IllegalArgumentException 落 500。
 */
class ApplicationSpaceServiceErrorContractTest {

    private val applicationStore = mock(ApplicationRepository::class.java)
    private val spaceService = mock(ISpaceService::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)

    private val service = net.uiam.authn.service.impl.user.ApplicationSpaceServiceImpl(
        applicationStore = applicationStore,
        spaceService = spaceService,
        tenantService = tenantService
    )

    @Test
    fun `grantAccess unknown application id fails with resource_not_found`() {
        `when`(applicationStore.findAppByUuid("ghost-app")).thenReturn(null)

        val ex = assertThrows<ProblemException> {
            service.grantAccess(
                applicationId = "ghost-app",
                spaceId = "space-uuid",
                permissions = listOf("read"),
                createdBy = 1L,
                expiresAt = null
            )
        }
        assertEquals("resource_not_found", ex.code)
    }

    @Test
    fun `grantAccess unknown space id fails with space_not_found`() {
        `when`(applicationStore.findAppByUuid("app-uuid")).thenReturn(ApplicationEntity(id = 11L))
        `when`(spaceService.getByUuid("ghost-space")).thenReturn(null)

        val ex = assertThrows<ProblemException> {
            service.grantAccess(
                applicationId = "app-uuid",
                spaceId = "ghost-space",
                permissions = listOf("read"),
                createdBy = 1L,
                expiresAt = null
            )
        }
        assertEquals("space_not_found", ex.code)
    }
}
