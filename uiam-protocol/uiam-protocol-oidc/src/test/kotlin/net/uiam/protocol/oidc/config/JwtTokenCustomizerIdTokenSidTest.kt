package net.uiam.protocol.oidc.config

import org.assertj.core.api.Assertions.assertThat
import org.jooq.DSLContext
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.oidc.IdTokenClaimNames
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.JwsHeader
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext
import net.uiam.protocol.oidc.service.SessionTrackingAuthorizationServiceDecorator
import java.time.Instant

/**
 * ID_TOKEN `sid` / `auth_time` 定制单测（无状态 SPA 适配）：
 * - 无状态授权记录（经 [SessionTrackingAuthorizationServiceDecorator] 持久化、无 HttpSession）不写 `sid` 与 `auth_time`；
 * - 历史存量记录若带 `op_session_id` 属性仍兼容透传 `sid` / `auth_time`。
 */
class JwtTokenCustomizerIdTokenSidTest {

    private val customizer = JwtTokenCustomizerConfig(Mockito.mock(DSLContext::class.java))
        .jwtTokenCustomizer()

    @Test
    fun `stateless authorization saved via decorator omits sid and auth_time on id_token`() {
        val delegate = Mockito.mock(OAuth2AuthorizationService::class.java)
        val decorator = SessionTrackingAuthorizationServiceDecorator(delegate)
        val statelessAuthz = OAuth2Authorization.withRegisteredClient(registeredClient())
            .id("authz-stateless")
            .principalName("0198c0de-0000-7000-8000-000000000001")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .token(OAuth2AuthorizationCode("code-stateless", Instant.now(), Instant.now().plusSeconds(300)))
            .build()
        decorator.save(statelessAuthz)

        val captor = ArgumentCaptor.forClass(OAuth2Authorization::class.java)
        Mockito.verify(delegate).save(captor.capture())

        val claims = JwtClaimsSet.builder().claim(IdTokenClaimNames.SUB, "alice")
        val context = JwtEncodingContext
            .with(JwsHeader.with(SignatureAlgorithm.RS256), claims)
            .tokenType(OAuth2TokenType(OidcParameterNames.ID_TOKEN))
            .registeredClient(registeredClient())
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorization(captor.value)
            .build()

        customizer.customize(context)

        val built = claims.build()
        assertThat(built.subject).isEqualTo("alice")
        assertThat(built.hasClaim("sid")).isFalse
        assertThat(built.hasClaim("auth_time")).isFalse
    }

    @Test
    fun `legacy authorization with op session attrs still maps sid and auth_time`() {
        val claims = JwtClaimsSet.builder().claim(IdTokenClaimNames.SUB, "u-42")
        val context = idTokenContext(claims, opSessionId = "sess-1")

        customizer.customize(context)

        val built = claims.build()
        assertThat(built.getClaimAsString("sid"))
            .isEqualTo(SessionTrackingAuthorizationServiceDecorator.encodeSid("sess-1"))
        assertThat(built.getClaimAsInstant("auth_time")).isNotNull
    }

    @Test
    fun `id_token without op session attrs omits sid`() {
        val claims = JwtClaimsSet.builder().claim(IdTokenClaimNames.SUB, "u-42")
        val context = idTokenContext(claims, opSessionId = null)

        customizer.customize(context)

        val built = claims.build()
        assertThat(built.hasClaim("sid")).isFalse
        assertThat(built.hasClaim("auth_time")).isFalse
    }

    @Test
    fun `access token context passes through id-token branch without claims`() {
        val claims = JwtClaimsSet.builder().claim("sub", "u-1")
        val context = JwtEncodingContext
            .with(JwsHeader.with(SignatureAlgorithm.RS256), claims)
            .tokenType(OAuth2TokenType.ACCESS_TOKEN)
            .build()

        customizer.customize(context)

        assertThat(claims.build()).isNotNull
    }

    private fun idTokenContext(claims: JwtClaimsSet.Builder, opSessionId: String?): JwtEncodingContext {
        var authzBuilder = OAuth2Authorization.withRegisteredClient(registeredClient())
            .id("authz-1")
            .principalName("u-42")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .token(OAuth2AuthorizationCode("code-1", Instant.now(), Instant.now().plusSeconds(300)))
        if (opSessionId != null) {
            authzBuilder = authzBuilder
                .attribute(SessionTrackingAuthorizationServiceDecorator.ATTR_OP_SESSION_ID, opSessionId)
                .attribute(
                    SessionTrackingAuthorizationServiceDecorator.ATTR_OP_SESSION_CREATED,
                    Instant.now().minusSeconds(60)
                )
        }
        return JwtEncodingContext
            .with(JwsHeader.with(SignatureAlgorithm.RS256), claims)
            .tokenType(OAuth2TokenType(OidcParameterNames.ID_TOKEN))
            .registeredClient(registeredClient())
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorization(authzBuilder.build())
            .build()
    }

    private fun registeredClient(): RegisteredClient =
        RegisteredClient.withId("client-1")
            .clientId("cli-1")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("https://rp.example.com/cb")
            .scope("openid")
            .clientSettings(ClientSettings.builder().build())
            .tokenSettings(TokenSettings.builder().build())
            .build()
}
