package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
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
import net.uiam.authn.domain.req.ApplicationUpdateReq
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IOAuth2TokenService
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService

/**
 * refresh token 轮换策略 per-client 持久化（integration-scenarios 005）：
 * 创建默认轮换（false），显式 true 可选复用；更新可翻转；Resp 回显。
 */
class ApplicationReuseRefreshTokensTest {

    private val applicationStore = mock(ApplicationRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val oAuth2TokenService = mock(IOAuth2TokenService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)
    private val revocationService = mock(ISubjectTokenRevocationService::class.java)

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
            subjectTokenRevocationService = revocationService
        )
    }

    private fun createReq(reuse: Boolean?) = ApplicationCreateReq(
        code = "demoapp", name = "示例应用", description = null,
        appType = "SERVICE", grantTypes = emptyList(), scopes = emptyList(),
        redirectUris = emptyList(), tokenEndpointAuthMethod = "client_secret_basic",
        reuseRefreshTokens = reuse,
        logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null
    )

    private fun updateReq(reuse: Boolean?) = ApplicationUpdateReq(
        name = "示例应用", description = null, appType = null,
        redirectUris = emptyList(), grantTypes = emptyList(), scopes = emptyList(),
        tokenEndpointAuthMethod = null, isDefaultLogin = null, reuseRefreshTokens = reuse,
        logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null
    )

    @Test
    fun `create defaults to rotation and explicit reuse persists`() {
        `when`(applicationStore.insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)

        service.createApplication("10", createReq(reuse = null))
        service.createApplication("10", createReq(reuse = true))

        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore, org.mockito.Mockito.times(2)).insertApp(captor.capture() ?: ApplicationEntity())
        assertFalse(captor.allValues[0].reuseRefreshTokens, "默认轮换（false）")
        assertTrue(captor.allValues[1].reuseRefreshTokens, "显式 true 复用")
    }

    @Test
    fun `update flips reuse setting and resp exposes it`() {
        `when`(applicationStore.findAppByUuidOrId(any(String::class.java) ?: "")).thenReturn(
            ApplicationEntity(
                id = 42L, uuid = "app-uuid", tenantId = 10L,
                clientId = "demoapp", name = "示例应用",
                authenticationMethod = "client_secret_basic",
                reuseRefreshTokens = false
            )
        )
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)

        val resp = service.updateApplication("app-uuid", updateReq(reuse = true))!!

        assertEquals(true, resp.reuseRefreshTokens, "Resp 回显轮换策略")
        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).updateApp(captor.capture() ?: ApplicationEntity())
        assertTrue(captor.value!!.reuseRefreshTokens, "更新落库生效")
    }
}
