package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.repository.ApplicationRepository

/**
 * 兼容端点客户端创建落库测试（integration-scenarios 092/093）：
 * `createClient/createPublicClient/createDeviceClient` 此前走
 * `RegisteredClientRepository.save()` 的 no-op——返回内存对象 id="0"，
 * 重启即消失、无法参与授权。本测试锁定"真实写 authn_applications"。
 */
class OAuth2ClientManagementPersistTest {

    private val applicationRepository = mock(ApplicationRepository::class.java)
    private val clientRepository = mock(RegisteredClientRepository::class.java)
    private val passwordEncoder = BCryptPasswordEncoder(4)

    private lateinit var service: OAuth2ClientManagementServiceImpl

    @BeforeEach
    fun setUp() {
        service = OAuth2ClientManagementServiceImpl(applicationRepository, passwordEncoder, clientRepository)
    }

    private fun registeredClient(): RegisteredClient =
        RegisteredClient.withId("42").clientId("cli-app").clientSecret("x")
            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("http://localhost:8081/authorized")
            .build()

    private fun capturedEntity(): ApplicationEntity {
        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationRepository).insertApp(captor.capture() ?: ApplicationEntity())
        return captor.value!!
    }

    @Test
    fun `createPublicClient persists application row with none auth and PKCE`() {
        `when`(clientRepository.findByClientId(eq("cli-app") ?: "")).thenReturn(registeredClient())

        val result = service.createPublicClient("cli-app", "Lex CLI", setOf("http://localhost:3000/cb"))

        assertEquals("42", result.id, "返回的必须是落库后回读的真实 client（不再是内存对象 id=0）")
        val entity = capturedEntity()
        assertEquals("none", entity.authenticationMethod)
        assertTrue(entity.requireProofKey, "公共客户端落库即强制 PKCE")
        assertTrue(entity.requireConsent)
        assertTrue(entity.redirectUris!!.contains("http://localhost:3000/cb"))
        assertTrue(entity.allowedGrantTypes!!.contains("authorization_code"))
    }

    @Test
    fun `createPublicClient without redirect uris is rejected`() {
        assertThrows(RuntimeException::class.java) {
            service.createPublicClient("cli-app", "Lex CLI", emptySet())
        }
    }

    @Test
    fun `createDeviceClient persists device_code grant`() {
        `when`(clientRepository.findByClientId(eq("tv-app") ?: "")).thenReturn(registeredClient())

        service.createDeviceClient("tv-app", "Living Room TV")

        val entity = capturedEntity()
        assertEquals("none", entity.authenticationMethod)
        assertTrue(
            entity.allowedGrantTypes!!.contains("urn:ietf:params:oauth:grant-type:device_code"),
            "设备客户端落库必须携带 device_code grant"
        )
    }

    @Test
    fun `createClient stores bcrypt secret`() {
        `when`(clientRepository.findByClientId(any(String::class.java) ?: "")).thenReturn(registeredClient())

        service.createClient("web-app", "plain-secret", "Web App", setOf("http://localhost:8080/cb"))

        val entity = capturedEntity()
        assertTrue(entity.secret!!.startsWith("{bcrypt}"), "兼容端点创建的机密客户端同样只落哈希（022）")
        assertTrue(entity.allowedGrantTypes!!.contains("client_credentials"))
    }
}
