package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.protocol.oidc.service.IActiveTokenService

/**
 * 单端登出撤销语义（integration-scenarios 005/006）：
 * /v1/logout 只拉黑 access jti 时，refresh 在 TTL 内仍可换新 access（新 jti 绕过黑名单）。
 * 修复后 revokeToken 必须连坐授权记录（invalidated=true），refresh 侧校验（TokenServiceImpl
 * 步骤 3）由此闭合。
 */
class TokenRevocationServiceImplTest {

    private val jwtDecoder = mock(JwtDecoder::class.java)
    private val tokenBlacklistService = mock(ITokenBlacklistService::class.java)
    private val activeTokenService = mock(IActiveTokenService::class.java)
    private val authorizationService = mock(OAuth2AuthorizationService::class.java)

    private lateinit var service: TokenRevocationServiceImpl

    @BeforeEach
    fun setUp() {
        service = TokenRevocationServiceImpl(
            jwtDecoder = jwtDecoder,
            tokenBlacklistService = tokenBlacklistService,
            activeTokenService = activeTokenService,
            authorizationService = authorizationService
        )
    }

    private fun stubJwt(token: String, jti: String) {
        `when`(jwtDecoder.decode(token)).thenReturn(
            Jwt.withTokenValue(token)
                .header("alg", "RS256")
                .claim("jti", jti)
                .subject("u-42")
                .expiresAt(java.time.Instant.now().plusSeconds(3600))
                .build()
        )
    }

    @Test
    fun `revokeToken blacklists jti and invalidates authorization record`() {
        stubJwt("the-access-token", "jti-1")
        val authorization = OAuth2Authorization.withRegisteredClient(
            org.springframework.security.oauth2.server.authorization.client.RegisteredClient.withId("42")
                .clientId("demoapp")
                .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.CLIENT_CREDENTIALS)
                .redirectUri("http://localhost:8081/authorized")
                .build()
        )
            .principalName("u-42")
            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.CLIENT_CREDENTIALS)
            .build()
        `when`(
            authorizationService.findByToken(
                any(String::class.java) ?: "",
                any(org.springframework.security.oauth2.server.authorization.OAuth2TokenType::class.java)
                    ?: org.springframework.security.oauth2.server.authorization.OAuth2TokenType.ACCESS_TOKEN
            )
        ).thenReturn(authorization)

        val resp = service.revokeToken("the-access-token")

        assertTrue(resp.success)
        assertEquals("jti-1", resp.tokenJti)
        verify(tokenBlacklistService).blacklistOnLogout(eq("jti-1") ?: "", any(java.time.Duration::class.java))

        val captor = ArgumentCaptor.forClass(OAuth2Authorization::class.java)
        verify(authorizationService).save(captor.capture() ?: authorization)
        assertEquals(
            true,
            captor.value!!.getAttributes()?.get("invalidated"),
            "登出必须置授权记录 invalidated——否则 refresh 在 TTL 内仍可换新 access"
        )
    }

    @Test
    fun `revokeToken succeeds even when authorization record is absent`() {
        // /v1/login 的会话型 token 可能没有授权记录——登出不因此失败
        stubJwt("bare-token", "jti-2")
        `when`(
            authorizationService.findByToken(
                any(String::class.java) ?: "",
                any(org.springframework.security.oauth2.server.authorization.OAuth2TokenType::class.java)
                    ?: org.springframework.security.oauth2.server.authorization.OAuth2TokenType.ACCESS_TOKEN
            )
        ).thenReturn(null)

        val resp = service.revokeToken("bare-token")

        assertTrue(resp.success, "无授权记录时登出仍成功（黑名单已生效）")
    }

    @Test
    fun `revokeToken with invalid jwt returns failure`() {
        `when`(jwtDecoder.decode(any(String::class.java) ?: "")).thenThrow(
            org.springframework.security.oauth2.jwt.BadJwtException("bad")
        )

        val resp = service.revokeToken("garbage")

        assertEquals(false, resp.success)
        assertNotNull(resp.message)
    }
}
