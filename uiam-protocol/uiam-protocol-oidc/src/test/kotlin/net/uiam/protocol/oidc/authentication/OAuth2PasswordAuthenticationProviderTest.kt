package net.uiam.protocol.oidc.authentication

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator
import net.uiam.authn.domain.UiamUserDetails
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.ILoginAttemptTracker
import net.uiam.core.service.system.ITenantService
import net.uiam.protocol.oidc.service.IActiveTokenService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * OAuth2 password grant 的 503 语义（legacy ERP sidecar bridge，task-8 fix round 1）：
 *
 * - 身份源不可达（identity_source_unreachable）经 verifyPasswordForMembership 上抛后，
 *   本端点按 RFC 6749 §5.2 渲染为 error=invalid_grant + error_description=稳定问题码，
 *   绝不折算为「用户名或密码错误」，也不计防爆破失败（SAS 过滤器只渲染
 *   OAuth2AuthenticationException，裸 ProblemException 会被
 *   TenantAwareAuthenticationProviderDecorator 再折成 invalid_grant(detail)）；
 * - 一次性密码待改密（password_change_required，D5）同样按稳定问题码折叠进
 *   invalid_grant（error_description=password_change_required），不计失败——
 *   前端据此跳转一次性密码改密页；
 * - 密码错误保持 invalid_grant / "Invalid username or password" 且计入失败。
 *
 * @author UIAM Team
 */
class OAuth2PasswordAuthenticationProviderTest {

    private val userDetailsService = mock(UserDetailsService::class.java)
    private val passwordEncoder = mock(PasswordEncoder::class.java)
    private val authorizationService = mock(OAuth2AuthorizationService::class.java)
    @Suppress("UNCHECKED_CAST")
    private val tokenGenerator = mock(OAuth2TokenGenerator::class.java) as OAuth2TokenGenerator<*>
    private val registeredClientRepository = mock(RegisteredClientRepository::class.java)
    private val activeTokenService = mock(IActiveTokenService::class.java)
    private val tenantService = mock(ITenantService::class.java)
    private val loginAttemptTracker = mock(ILoginAttemptTracker::class.java)
    private val credentialBaseService = mock(ICredentialBaseService::class.java)

    private val provider = OAuth2PasswordAuthenticationProvider(
        userDetailsService,
        passwordEncoder,
        authorizationService,
        tokenGenerator,
        registeredClientRepository,
        activeTokenService,
        tenantService,
        loginAttemptTracker,
        credentialBaseService,
    )

    private val registeredClient = RegisteredClient.withId("client-1")
        .clientId("client-1")
        .clientSecret("{noop}secret")
        .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
        .authorizationGrantType(AuthorizationGrantType("password"))
        .clientSettings(ClientSettings.builder().build())
        .tokenSettings(TokenSettings.builder().build())
        .build()

    private val clientPrincipal = OAuth2ClientAuthenticationToken(
        registeredClient,
        ClientAuthenticationMethod.CLIENT_SECRET_POST,
        "secret",
    ).apply { isAuthenticated = true }

    private val userDetails = mock(UiamUserDetails::class.java)

    @BeforeEach
    fun setUp() {
        SecurityContextHolder.clearContext()
        `when`(registeredClientRepository.findByClientId("client-1")).thenReturn(registeredClient)
    }

    private fun passwordGrantToken(password: String) = OAuth2PasswordAuthenticationToken(
        clientPrincipal,
        "alice",
        password,
        null,
        emptySet(),
        mapOf("client_id" to "client-1", "client_secret" to "secret"),
    )

    private fun stubLoadedUser() {
        `when`(userDetailsService.loadUserByUsername("alice")).thenReturn(userDetails)
        `when`(userDetails.userId).thenReturn("202")
    }

    @Test
    fun `unreachable identity source is reported with its stable problem code and is not counted as a failed attempt`() {
        stubLoadedUser()
        `when`(credentialBaseService.verifyPasswordForMembership(202L, "erp-pw")).thenThrow(
            ProblemException("identity_source_unreachable", detail = "源不在线")
        )

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            provider.authenticate(passwordGrantToken("erp-pw"))
        }

        assertEquals("invalid_grant", ex.error.errorCode, "OAuth2 错误模型无 5xx 业务态，error 恒 invalid_grant")
        assertEquals("identity_source_unreachable", ex.error.description, "error_description 必须是稳定问题码，不得是原始异常文案")
        verify(loginAttemptTracker, never()).loginFailed(anyString())
        verify(loginAttemptTracker, never()).loginSucceeded(anyString())
    }

    @Test
    fun `password_change_required is folded into invalid_grant with its stable problem code and is not counted`() {
        stubLoadedUser()
        `when`(credentialBaseService.verifyPasswordForMembership(202L, "one-time-pw")).thenThrow(
            ProblemException("password_change_required", detail = "首次登录必须先修改密码")
        )

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            provider.authenticate(passwordGrantToken("one-time-pw"))
        }

        assertEquals("invalid_grant", ex.error.errorCode, "D5：OAuth2 错误模型恒 invalid_grant")
        assertEquals("password_change_required", ex.error.description, "error_description 必须带出稳定问题码，前端据此跳改密页")
        verify(loginAttemptTracker, never()).loginFailed(anyString())
        verify(loginAttemptTracker, never()).loginSucceeded(anyString())
    }

    @Test
    fun `wrong password still counts as a failed attempt and keeps the generic message`() {
        stubLoadedUser()
        `when`(credentialBaseService.verifyPasswordForMembership(202L, "wrong")).thenReturn(false)

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            provider.authenticate(passwordGrantToken("wrong"))
        }

        assertEquals("invalid_grant", ex.error.errorCode)
        assertEquals("Invalid username or password", ex.error.description)
        verify(loginAttemptTracker).loginFailed("alice")
    }
}
