package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.repository.ApplicationRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 统一错误出口（R18 wave2 服务层）：OAuth2ClientManagementServiceImpl.resetClientSecret
 * 的两个失败分支——按 clientId 查不到应用（404 client_not_found）、重置后回读失败
 * （500 system_error，与同文件 create* 的「创建后无法回读」口径一致）——
 * 都必须是 ProblemException，不能是裸 IllegalArgumentException。
 */
class OAuth2ClientManagementErrorContractTest {

    private val applicationRepository = mock(ApplicationRepository::class.java)
    private val passwordEncoder = mock(PasswordEncoder::class.java)
    private val clientRepository = mock(RegisteredClientRepository::class.java)

    private val service = OAuth2ClientManagementServiceImpl(
        applicationRepository = applicationRepository,
        passwordEncoder = passwordEncoder,
        clientRepository = clientRepository
    )

    @Test
    fun `resetClientSecret unknown clientId fails with client_not_found`() {
        `when`(applicationRepository.findAppByClientId("ghost-client")).thenReturn(null)

        val ex = assertThrows<ProblemException> {
            service.resetClientSecret("ghost-client", "new-secret")
        }
        assertEquals("client_not_found", ex.code)
    }

    @Test
    fun `resetClientSecret reload failure fails with system_error`() {
        val app = ApplicationEntity(clientId = "client-x")
        `when`(applicationRepository.findAppByClientId("client-x")).thenReturn(app)
        `when`(passwordEncoder.encode("new-secret")).thenReturn("{bcrypt}hash")
        `when`(clientRepository.findByClientId("client-x")).thenReturn(null)

        val ex = assertThrows<ProblemException> {
            service.resetClientSecret("client-x", "new-secret")
        }
        assertEquals("system_error", ex.code)
    }

    @Test
    fun `resetClientSecret happy path returns reloaded client`() {
        val app = ApplicationEntity(clientId = "client-x")
        `when`(applicationRepository.findAppByClientId("client-x")).thenReturn(app)
        `when`(passwordEncoder.encode("new-secret")).thenReturn("{bcrypt}hash")
        val registered = RegisteredClient.withId("1")
            .clientId("client-x")
            .clientSecret("s")
            .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
            .build()
        `when`(clientRepository.findByClientId("client-x")).thenReturn(registered)

        assertEquals(registered, service.resetClientSecret("client-x", "new-secret"))
    }
}
