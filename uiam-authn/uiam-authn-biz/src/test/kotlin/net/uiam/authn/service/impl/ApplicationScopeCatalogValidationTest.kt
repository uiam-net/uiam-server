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
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 应用 allowed_scopes 目录校验（integration-scenarios 038/054）：
 * create/update 引用 scope 时必须 ⊆ 目录内且启用的值——未注册/已停用 → 400 invalid 参数错误。
 * 目录未装配（scopeStore=null，裁剪部署/既有单测）时跳过校验（向后兼容）。
 */
class ApplicationScopeCatalogValidationTest {

    private val applicationStore = mock(ApplicationRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val oAuth2TokenService = mock(IOAuth2TokenService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)
    private val revocationService = mock(ISubjectTokenRevocationService::class.java)
    private val scopeStore = mock(ScopeRepository::class.java)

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
            scopeStore = scopeStore
        )
        `when`(applicationStore.insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)
    }

    private fun req(scopes: List<String>) = ApplicationCreateReq(
        code = "demoapp",
        name = "示例应用",
        description = null,
        appType = "SERVICE",
        redirectUris = listOf(),
        grantTypes = listOf("client_credentials"),
        scopes = scopes,
        tokenEndpointAuthMethod = "client_secret_basic",
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null
    )

    @Test
    fun `unregistered scope is rejected with catalog hint`() {
        // 目录内启用：crm.read；crm.delete 未注册
        `when`(scopeStore.findEnabledCodes(listOf("crm.read", "crm.delete"), 10L))
            .thenReturn(setOf("crm.read"))

        val ex = assertThrows(ProblemException::class.java) {
            service.createApplication("10", req(listOf("crm.read", "crm.delete")))
        }
        assertTrue(ex.message!!.contains("crm.delete"), ex.message)
        assertTrue(ex.message!!.contains("/admv1/scopes"), ex.message)
    }

    @Test
    fun `registered enabled scope passes and allowed_scopes persisted`() {
        `when`(scopeStore.findEnabledCodes(listOf("crm.read"), 10L)).thenReturn(setOf("crm.read"))

        service.createApplication("10", req(listOf("crm.read")))

        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        assertTrue(captor.value!!.allowedScopes!!.contains("crm.read"))
    }
}
