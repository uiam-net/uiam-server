package net.uiam.protocol.oidc.authentication

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotSame
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.Mockito.`when`
import org.mockito.Mockito.doThrow
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.service.security.TenantStatusGuard
import net.uiam.core.service.security.TenantSuspendedException
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * [TenantAwareAuthenticationProviderDecorator] 测试（integration-scenarios 062）。
 *
 * 租户停用/过期后，client_credentials 与 refresh_token 两条 token 签发通道必须
 * 以 invalid_grant 拒绝（SAS 内置 provider 不感知租户状态，M2M 应用否则可无限续命）。
 */
class TenantAwareAuthenticationProviderDecoratorTest {

    private val tenantStatusGuard = mock(TenantStatusGuard::class.java)
    private val delegate = mock(AuthenticationProvider::class.java)
    private val decorator = TenantAwareAuthenticationProviderDecorator(delegate, tenantStatusGuard)

    @Test
    fun `suspended tenant is rejected with invalid_grant before delegate runs`() {
        doThrow(TenantSuspendedException(42L)).`when`(tenantStatusGuard).requireActive(42L)

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            decorator.authenticate(clientGrantAuthentication(tenantId = 42L))
        }

        assertEquals(OAuth2ErrorCodes.INVALID_GRANT, ex.error.errorCode)
        verify(delegate, never()).authenticate(any(Authentication::class.java))
    }

    @Test
    fun `active tenant request is delegated unchanged`() {
        val result = mock(Authentication::class.java)
        `when`(delegate.authenticate(any(Authentication::class.java))).thenReturn(result)

        val out = decorator.authenticate(clientGrantAuthentication(tenantId = 42L))

        assertSame(result, out)
        verify(tenantStatusGuard).requireActive(42L)
    }

    @Test
    fun `client without tenant setting skips the guard`() {
        val result = mock(Authentication::class.java)
        `when`(delegate.authenticate(any(Authentication::class.java))).thenReturn(result)

        val out = decorator.authenticate(clientGrantAuthentication(tenantId = null))

        assertSame(result, out)
        verify(tenantStatusGuard, never()).requireActive(anyLong())
    }

    @Test
    fun `delegate returning null is rejected as invalid_grant`() {
        `when`(delegate.authenticate(any(Authentication::class.java))).thenReturn(null)

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            decorator.authenticate(clientGrantAuthentication(tenantId = 42L))
        }

        assertEquals(OAuth2ErrorCodes.INVALID_GRANT, ex.error.errorCode)
    }

    /**
     * provider 链里的业务失败（如 JWT customizer 的 AIC 门禁抛的 ProblemException）：
     * SAS 的 token 端点过滤器只接 OAuth2AuthenticationException，别的异常会逃出过滤器链
     * 落成容器错误页。统一出口是 MVC advice，接不到过滤器——只能在 provider 边界翻译。
     */
    @Test
    fun `business failure thrown by the delegate leaves as an OAuth2 error instead of escaping the token endpoint`() {
        `when`(delegate.authenticate(any(Authentication::class.java))).thenThrow(
            ProblemException(ErrorCodeEnum.AGENT_AIC_STATUS_INVALID.problemCode, "Agent AIC status does not permit token issuance")
        )

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            decorator.authenticate(clientGrantAuthentication(tenantId = null))
        }

        assertEquals(OAuth2ErrorCodes.INVALID_GRANT, ex.error.errorCode)
        assertEquals("Agent AIC status does not permit token issuance", ex.error.description)
    }

    @Test
    fun `customizer replaces only token grant providers and keeps others untouched`() {
        val authorizationService = mock(OAuth2AuthorizationService::class.java)
        val tokenGenerator = mock(OAuth2TokenGenerator::class.java)
        val clientCredentialsProvider = OAuth2ClientCredentialsAuthenticationProvider(authorizationService, tokenGenerator)
        val refreshTokenProvider = OAuth2RefreshTokenAuthenticationProvider(authorizationService, tokenGenerator)
        val untouched = mock(AuthenticationProvider::class.java)

        val providers = mutableListOf<AuthenticationProvider>(
            clientCredentialsProvider, untouched, refreshTokenProvider
        )
        TenantAwareProviderCustomizer(tenantStatusGuard).decorate(providers)

        assertNotSame(clientCredentialsProvider, providers[0])
        assertTrue(providers[0] is TenantAwareAuthenticationProviderDecorator)
        assertSame(untouched, providers[1])
        assertTrue(providers[2] is TenantAwareAuthenticationProviderDecorator)

        // supports 委托给原 provider（SAS 7 请求类为 *AuthenticationToken）
        val decorated = providers[0] as TenantAwareAuthenticationProviderDecorator
        assertTrue(decorated.supports(OAuth2ClientCredentialsAuthenticationToken::class.java))
    }

    /**
     * 构造一个 principal 为 OAuth2ClientAuthenticationToken 的 token-grant 请求，
     * clientSettings 携带（或不携带）uiam.tenant_id。
     */
    private fun clientGrantAuthentication(tenantId: Long?): Authentication {
        val base = RegisteredClient.withId("rc-1")
            .clientId("client-1")
            .clientSecret("secret")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
            .build()
        val settings = if (tenantId != null) {
            ClientSettings.builder().setting("uiam.tenant_id", tenantId).build()
        } else {
            ClientSettings.builder().build()
        }
        val registeredClient = RegisteredClient.from(base)
            .clientSettings(settings)
            .build()
        val clientToken = OAuth2ClientAuthenticationToken(
            registeredClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
            "credentials"
        )
        val authentication = mock(Authentication::class.java)
        `when`(authentication.principal).thenReturn(clientToken)
        return authentication
    }
}
