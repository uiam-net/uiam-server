package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import net.uiam.protocol.oidc.service.IActiveTokenService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 统一错误出口（R18 wave2 服务层）：TokenServiceImpl.generateToken 按请求 clientId
 * 查不到注册客户端时必须是业务码 client_not_found（404），
 * 不能让裸 IllegalArgumentException 落 500。
 */
class TokenServiceErrorContractTest {

    @Test
    fun `generateToken unknown client id fails with client_not_found`() {
        val registeredClientRepository = mock(RegisteredClientRepository::class.java)
        `when`(registeredClientRepository.findByClientId("ghost-client")).thenReturn(null)

        val service = TokenServiceImpl(
            registeredClientRepository = registeredClientRepository,
            authorizationService = mock(org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService::class.java),
            tokenGenerator = mock(org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator::class.java),
            activeTokenService = mock(IActiveTokenService::class.java),
            authorizationServerSettings = AuthorizationServerSettings.builder().build(),
            membershipStatusGuard = null,
            tokenBlacklistService = null
        )

        val ex = assertThrows<ProblemException> {
            service.generateToken(
                userId = 42L,
                username = "alice",
                tenantCode = null,
                tenantId = null,
                tenantName = null,
                clientId = "ghost-client",
                scopes = null,
                extraClaims = null
            )
        }
        assertEquals("client_not_found", ex.code)
    }
}
