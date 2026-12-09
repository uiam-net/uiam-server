package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.repository.ScopeRepository
import net.uiam.authn.service.IOAuth2TokenService
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.core.domain.resp.QuotaUsageResp
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.space.ISpaceQuotaService
import net.uiam.core.service.system.ITenantBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 租户应用数配额（integration-scenarios 029）：
 * createApplication 超限抛 QUOTA_EXCEEDED（错误信息含 current/limit，console 可渲染引导）；
 * 未超限正常创建；配额服务未装配（裁剪部署/存量单测）时跳过预检。
 */
class ApplicationQuotaTest {

    private val applicationStore = mock(ApplicationRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val oAuth2TokenService = mock(IOAuth2TokenService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)
    private val revocationService = mock(ISubjectTokenRevocationService::class.java)
    private val scopeStore = mock(ScopeRepository::class.java)
    private val quotaService = mock(ISpaceQuotaService::class.java)

    private lateinit var service: ApplicationAdminServiceImpl

    @BeforeEach
    fun setUp() {
        service = ApplicationAdminServiceImpl(
            applicationStore = applicationStore,
            eventPublisher = eventPublisher,
            oAuth2TokenService = oAuth2TokenService,
            membershipRepository = membershipRepository,
            tenantService = tenantService,
            passwordEncoder = BCryptPasswordEncoder(4),
            subjectTokenRevocationService = revocationService,
            scopeStore = scopeStore,
            spaceQuotaService = quotaService
        )
        `when`(applicationStore.insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)
    }

    private fun req() = ApplicationCreateReq(
        code = "demoapp",
        name = "示例应用",
        description = null,
        appType = "SERVICE",
        redirectUris = listOf(),
        grantTypes = listOf("client_credentials"),
        scopes = listOf(),
        tokenEndpointAuthMethod = "client_secret_basic",
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null
    )

    @Test
    fun `quota exceeded error carries current and limit`() {
        `when`(quotaService.canCreateApplication(10L)).thenReturn(false)
        `when`(quotaService.getQuotaUsage(10L)).thenReturn(
            QuotaUsageResp(
                tenantId = "t-uuid", spaceCount = 1, maxSpaces = 10,
                userCount = 5, maxUsers = 100, canCreateSpace = true, canCreateUser = true,
                applicationCount = 2, maxApplications = 2, canCreateApplication = false
            )
        )

        val ex = assertThrows(ProblemException::class.java) {
            service.createApplication("10", req())
        }
        assertTrue(ex.message!!.contains("current: 2"), ex.message)
        assertTrue(ex.message!!.contains("limit: 2"), ex.message)
    }

    @Test
    fun `under limit proceeds to insert`() {
        `when`(quotaService.canCreateApplication(10L)).thenReturn(true)

        service.createApplication("10", req())

        verify(applicationStore).insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())
    }

    @Test
    fun `unlimited quota skips count check semantics`() {
        // -1 时 canCreateApplication 恒 true（配额服务语义），此处验证服务层只依赖该布尔
        `when`(quotaService.canCreateApplication(10L)).thenReturn(true)
        `when`(quotaService.getMaxApplications(10L)).thenReturn(-1)

        service.createApplication("10", req())

        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        assertTrue(captor.value != null)
    }
}
