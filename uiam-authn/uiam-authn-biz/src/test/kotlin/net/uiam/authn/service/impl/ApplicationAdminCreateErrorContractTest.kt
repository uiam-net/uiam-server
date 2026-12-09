package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IOAuth2TokenService
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * createApplication 落库失败分支错误契约（R18 统一错误出口收尾）：
 * insertApp 返回 0（服务端存储故障，请求侧不可触发）不再裸 `RuntimeException`
 * （落 500 且 detail 泄漏内部异常语义），改走 throwError(SYSTEM_ERROR) → problem+json
 * `system_error`。实际不可达：属防御性收口，测试钉住行为防回漂。
 */
class ApplicationAdminCreateErrorContractTest {

    private val applicationStore = mock(ApplicationRepository::class.java)

    private val service = ApplicationAdminServiceImpl(
        applicationStore = applicationStore,
        eventPublisher = mock(ApplicationEventPublisher::class.java),
        oAuth2TokenService = mock(IOAuth2TokenService::class.java),
        membershipRepository = mock(MembershipRepository::class.java),
        tenantService = mock(ITenantBaseService::class.java),
        passwordEncoder = BCryptPasswordEncoder(4),
        subjectTokenRevocationService = mock(ISubjectTokenRevocationService::class.java),
    )

    @BeforeEach
    fun setUp() {
        `when`(applicationStore.insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(0)
    }

    @Test
    fun `insertApp returning zero exits as system_error problem instead of bare RuntimeException`() {
        val ex = assertThrows(ProblemException::class.java) {
            service.createApplication(
                tenantId = "1",
                ApplicationCreateReq(
                    code = "my-app",
                    name = "My App",
                    description = null,
                    appType = "WEB",
                    logoUrl = null,
                    homeUrl = null,
                    privacyUrl = null,
                    termsUrl = null,
                )
            )
        }
        assertEquals("system_error", ex.code)
        assertEquals("创建应用失败", ex.detail)
    }
}
