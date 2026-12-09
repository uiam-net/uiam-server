package net.uiam.protocol.oidc.service

import jakarta.servlet.http.HttpServletRequest
import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import net.uiam.protocol.oidc.config.ResourceIndicators
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64

/**
 * 无状态 SPA 架构下的 [SessionTrackingAuthorizationServiceDecorator] 单测：
 * - 不得读取或创建 `HttpSession`，不再写入 cookie 绑定的 `op_session_id` / `op_session_created`；
 * - 保留 RFC 8707 `ResourceIndicators.ATTR_RESOURCE` 顶层属性提升（refresh 链不丢受众绑定）；
 * - 保留 `encodeSid` 等既有伴生常量与查询委托契约。
 */
class SessionTrackingAuthorizationServiceDecoratorTest {

    private val delegate = Mockito.mock(OAuth2AuthorizationService::class.java)

    @AfterEach
    fun tearDown() {
        RequestContextHolder.resetRequestAttributes()
    }

    @Test
    fun `save never touches HttpSession and omits op_session_id even when servlet request is bound`() {
        val request = Mockito.mock(HttpServletRequest::class.java)
        RequestContextHolder.setRequestAttributes(ServletRequestAttributes(request))

        val decorator = SessionTrackingAuthorizationServiceDecorator(delegate)
        decorator.save(authorizationWithCode())

        Mockito.verify(request, Mockito.never()).getSession(Mockito.anyBoolean())
        Mockito.verify(request, Mockito.never()).getSession()

        val captor = ArgumentCaptor.forClass(OAuth2Authorization::class.java)
        Mockito.verify(delegate).save(captor.capture())
        assertThat(captor.value.getAttribute<Any>(SessionTrackingAuthorizationServiceDecorator.ATTR_OP_SESSION_ID)).isNull()
        assertThat(captor.value.getAttribute<Any>(SessionTrackingAuthorizationServiceDecorator.ATTR_OP_SESSION_CREATED)).isNull()
    }

    @Test
    fun `save hoists RFC 8707 resource indicators from OAuth2AuthorizationRequest to top-level attribute`() {
        val authRequest = OAuth2AuthorizationRequest.authorizationCode()
            .authorizationUri("https://api.uiam.net/oidc/authorize")
            .clientId("cli-1")
            .redirectUri("https://rp.example.com/cb")
            .additionalParameters(
                mapOf(ResourceIndicators.REQUEST_PARAM to listOf("https://mcp.example.com:443/api", "urn:uiam:orders"))
            )
            .build()
        val authz = OAuth2Authorization.withRegisteredClient(registeredClient())
            .id("authz-res")
            .principalName("u-1")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .attribute(OAuth2AuthorizationRequest::class.java.name, authRequest)
            .token(OAuth2AuthorizationCode("code-1", Instant.now(), Instant.now().plusSeconds(300)))
            .build()

        val decorator = SessionTrackingAuthorizationServiceDecorator(delegate)
        decorator.save(authz)

        val captor = ArgumentCaptor.forClass(OAuth2Authorization::class.java)
        Mockito.verify(delegate).save(captor.capture())
        val hoisted = captor.value.getAttribute<List<String>>(ResourceIndicators.ATTR_RESOURCE)
        assertThat(hoisted).containsExactly("https://mcp.example.com/api", "urn:uiam:orders")
        assertThat(captor.value.getAttribute<Any>(SessionTrackingAuthorizationServiceDecorator.ATTR_OP_SESSION_ID)).isNull()
    }

    @Test
    fun `save keeps existing ATTR_RESOURCE unchanged and skips enrichment when empty`() {
        val existing = listOf("https://existing.example.com")
        val authz = OAuth2Authorization.withRegisteredClient(registeredClient())
            .id("authz-existing")
            .principalName("u-1")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .attribute(ResourceIndicators.ATTR_RESOURCE, existing)
            .build()

        val decorator = SessionTrackingAuthorizationServiceDecorator(delegate)
        decorator.save(authz)

        val captor = ArgumentCaptor.forClass(OAuth2Authorization::class.java)
        Mockito.verify(delegate).save(captor.capture())
        assertThat(captor.value.getAttribute<List<String>>(ResourceIndicators.ATTR_RESOURCE)).isEqualTo(existing)
    }

    @Test
    fun `findById and findByToken delegate unchanged`() {
        val decorator = SessionTrackingAuthorizationServiceDecorator(delegate)

        decorator.findById("id-1")
        decorator.findByToken("tok", OAuth2TokenType.ACCESS_TOKEN)

        Mockito.verify(delegate).findById("id-1")
        Mockito.verify(delegate).findByToken("tok", OAuth2TokenType.ACCESS_TOKEN)
    }

    @Test
    fun `encodeSid is sha256 base64url without padding`() {
        val expected = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(
                MessageDigest.getInstance("SHA-256")
                    .digest("sess-1".toByteArray(StandardCharsets.US_ASCII))
            )
        assertThat(SessionTrackingAuthorizationServiceDecorator.encodeSid("sess-1")).isEqualTo(expected)
    }

    private fun authorizationWithCode(): OAuth2Authorization =
        OAuth2Authorization.withRegisteredClient(registeredClient())
            .id("authz-1")
            .principalName("u-1")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .token(
                OAuth2AuthorizationCode("code-1", Instant.now(), Instant.now().plusSeconds(300))
            )
            .build()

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
