package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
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
import net.uiam.authn.service.IOAuth2TokenService
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService

/**
 * 公共客户端（none 认证）创建/重置密钥契约测试（integration-scenarios 093）：
 * 无 secret 是安全模型的一部分——不发、不存、不可重置；
 * 强制 PKCE 与显式回调白名单是创建的前置条件。
 */
class ApplicationPublicClientTest {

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

    private fun publicClientReq(redirectUris: List<String> = listOf("http://localhost:3000/callback")) =
        ApplicationCreateReq(
            code = "lexcorp-cli",
            name = "Lex CLI",
            description = null,
            appType = "SPA",
            grantTypes = emptyList(),
            scopes = emptyList(),
            redirectUris = redirectUris,
            tokenEndpointAuthMethod = "none",
            logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null
        )

    private fun stubInsert() {
        `when`(applicationStore.insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)
    }

    @Test
    fun `public client creation stores no secret and forces PKCE`() {
        stubInsert()

        val resp = service.createApplication("10", publicClientReq())

        assertNull(resp.clientSecret, "公共客户端不得签发 secret（一次性展示也不应有）")

        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        val entity = captor.value!!
        assertEquals("none", entity.authenticationMethod)
        assertNull(entity.secret, "落库 secret 必须为 null，不产生 {bcrypt} 哈希")
        assertTrue(entity.requireProofKey, "公共客户端强制 PKCE")
        assertTrue(entity.redirectUris!!.contains("http://localhost:3000/callback"), "回调白名单正式落库")
    }

    @Test
    fun `public client without redirect uris is rejected`() {
        assertThrows<RuntimeException> { service.createApplication("10", publicClientReq(redirectUris = emptyList())) }
            .let { assertTrue(it.message!!.contains("redirect_uris")) }
    }

    @Test
    fun `resetSecret rejects public client`() {
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(
            ApplicationEntity(
                id = 42L, uuid = "app-uuid", tenantId = 10L,
                clientId = "lexcorp-cli", authenticationMethod = "none"
            )
        )

        val ex = assertThrows<RuntimeException> { service.resetSecret("app-uuid") }
        assertTrue(ex.message!!.contains("none"), "公共客户端无 secret 可重置，错误需说明原因: ${ex.message}")
    }

    @Test
    fun `confidential client still gets one-time secret`() {
        stubInsert()
        `when`(applicationStore.findAppByUuidOrId(any(String::class.java) ?: "")).thenReturn(null)

        val resp = service.createApplication(
            "10",
            ApplicationCreateReq(
                code = "demoapp", name = "示例应用", description = null,
                appType = "SERVICE", grantTypes = emptyList(), scopes = emptyList(),
                redirectUris = emptyList(), tokenEndpointAuthMethod = "client_secret_basic",
                logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null
            )
        )

        assertTrue(resp.clientSecret!!.startsWith("cs-"), "机密客户端保持一次性明文 secret 契约（022）")
        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        assertFalse(captor.value!!.requireProofKey, "机密客户端默认不强制 PKCE（可按行开启）")
    }
}
