package net.uiam.authn.service.impl

import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.PlainJWT
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import net.uiam.protocol.oidc.service.IActiveTokenService
import net.uiam.authn.service.ITokenBlacklistService
import java.time.Duration
import java.time.Instant
import java.util.Date

/**
 * refresh 拉黑旧 access（integration-scenarios 005）：
 * blacklistOnRefresh 此前定义了但零调用方——旧 access 在剩余 TTL 内仍可用（并发双活窗口）。
 * 修复后 /v1/refresh 在生成新 token 前即拉黑旧 access jti（按剩余 TTL）。
 */
class TokenRefreshBlacklistTest {

    private val registeredClientRepository = mock(RegisteredClientRepository::class.java)
    private val authorizationService = mock(OAuth2AuthorizationService::class.java)
    private val tokenGenerator =
        mock(org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator::class.java)
    private val activeTokenService = mock(IActiveTokenService::class.java)
    private val authorizationServerSettings = AuthorizationServerSettings.builder().build()
    private val tokenBlacklistService = mock(ITokenBlacklistService::class.java)

    private lateinit var service: TokenServiceImpl

    @BeforeEach
    fun setUp() {
        service = TokenServiceImpl(
            registeredClientRepository = registeredClientRepository,
            authorizationService = authorizationService,
            tokenGenerator = tokenGenerator,
            activeTokenService = activeTokenService,
            authorizationServerSettings = authorizationServerSettings,
            membershipStatusGuard = null,
            tokenBlacklistService = tokenBlacklistService
        )
    }

    /** 构造带旧 access token（JWT 值含 jti/exp）的授权记录 */
    private fun authorizationWithOldAccess(jti: String, expiresAt: Instant): OAuth2Authorization {
        val oldAccessJwt = PlainJWT(
            JWTClaimsSet.Builder()
                .jwtID(jti)
                .subject("u-42")
                .expirationTime(Date.from(expiresAt))
                .build()
        ).serialize()
        val accessToken = OAuth2AccessToken(
            OAuth2AccessToken.TokenType.BEARER,
            oldAccessJwt,
            Instant.now().minusSeconds(3600),
            expiresAt
        )
        return OAuth2Authorization.withRegisteredClient(minimalClient())
            .principalName("u-42")
            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.CLIENT_CREDENTIALS)
            .token(accessToken)
            .refreshToken(
                org.springframework.security.oauth2.core.OAuth2RefreshToken(
                    "the-refresh-token", Instant.now().minusSeconds(60), Instant.now().plusSeconds(86400)
                )
            )
            .attribute("invalidated", false)
            .build()
    }

    private fun minimalClient() =
        org.springframework.security.oauth2.server.authorization.client.RegisteredClient.withId("42")
            .clientId("demoapp")
            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.CLIENT_CREDENTIALS)
            .redirectUri("http://localhost:8081/authorized")
            .build()

    @Test
    fun `refresh blacklists old access jti with remaining ttl before issuing new tokens`() {
        `when`(authorizationService.findByToken(any(String::class.java) ?: "", any(OAuth2TokenType::class.java) ?: OAuth2TokenType.REFRESH_TOKEN))
            .thenReturn(authorizationWithOldAccess("jti-old", Instant.now().plusSeconds(1800)))
        // 客户端查不到会在拉黑之后才失败——拉黑动作发生在其前面，正可用于断言
        `when`(registeredClientRepository.findByClientId(any(String::class.java) ?: "")).thenReturn(null)

        assertThrows<RuntimeException> { service.refreshToken("the-refresh-token") }

        val jtiCaptor = ArgumentCaptor.forClass(String::class.java)
        val ttlCaptor = ArgumentCaptor.forClass(Duration::class.java)
        verify(tokenBlacklistService).blacklistOnRefresh(
            jtiCaptor.capture() ?: "",
            ttlCaptor.capture() ?: Duration.ZERO
        )
        assertTrue(jtiCaptor.value == "jti-old", "旧 access 的 jti 必须拉黑: ${jtiCaptor.value}")
        val ttl = ttlCaptor.value
        assertTrue(ttl != null && ttl > Duration.ofMinutes(25) && ttl <= Duration.ofMinutes(30),
            "TTL 取旧 access 剩余有效期（约 30min）: $ttl")
    }

    @Test
    fun `blacklist failure does not abort refresh flow`() {
        `when`(authorizationService.findByToken(any(String::class.java) ?: "", any(OAuth2TokenType::class.java) ?: OAuth2TokenType.REFRESH_TOKEN))
            .thenReturn(authorizationWithOldAccess("jti-old2", Instant.now().plusSeconds(600)))
        `when`(tokenBlacklistService.blacklistOnRefresh(any(String::class.java) ?: "", any(Duration::class.java)))
            .thenThrow(RuntimeException("redis down"))
        `when`(registeredClientRepository.findByClientId(any(String::class.java) ?: "")).thenReturn(null)

        // 拉黑失败（如 Redis 宕机）降级为旧行为：不抛"拉黑异常"，按原流程继续（此处因客户端缺失而失败）
        val ex = assertThrows<RuntimeException> { service.refreshToken("the-refresh-token") }
        assertTrue(!ex.message!!.contains("redis"), "拉黑失败不得把 Redis 异常透传给刷新调用方")
    }

    @Test
    fun `expired old access is not blacklisted`() {
        // 旧 access 已过期（负 TTL）——无需拉黑（验签自然 401）
        `when`(authorizationService.findByToken(any(String::class.java) ?: "", any(OAuth2TokenType::class.java) ?: OAuth2TokenType.REFRESH_TOKEN))
            .thenReturn(authorizationWithOldAccess("jti-gone", Instant.now().minusSeconds(60)))
        `when`(registeredClientRepository.findByClientId(any(String::class.java) ?: "")).thenReturn(null)

        assertThrows<RuntimeException> { service.refreshToken("the-refresh-token") }

        verify(tokenBlacklistService, never())
            .blacklistOnRefresh(any(String::class.java) ?: "", any(Duration::class.java))
    }
}
