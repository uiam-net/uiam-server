package net.uiam.authn.controller.user

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.anyLong
import org.mockito.Mockito.doNothing
import org.mockito.Mockito.doThrow
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.data.redis.core.HashOperations
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import org.springframework.http.MediaType
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.authn.domain.OidcUserPrincipal
import net.uiam.authn.domain.req.AuthorizeReq
import net.uiam.authn.domain.req.ConsentProcessCommand
import net.uiam.authn.domain.resp.ConsentProcessResp
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.authn.service.impl.RedisOAuth2AuthorizationServiceImpl
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.security.TenantStatusGuard
import net.uiam.core.service.security.TenantSuspendedException
import net.uiam.protocol.oidc.config.OAuth2Properties
import net.uiam.protocol.oidc.config.ResourceIndicators
import org.springframework.security.oauth2.jwt.JwtEncoder
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator
import org.springframework.security.oauth2.server.authorization.token.OAuth2AccessTokenGenerator
import org.springframework.security.oauth2.server.authorization.token.OAuth2RefreshTokenGenerator
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.proc.SecurityContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter
import tools.jackson.databind.PropertyNamingStrategies
import tools.jackson.databind.json.JsonMapper
import tools.jackson.module.kotlin.KotlinModule
import net.uiam.protocol.oidc.config.JwtTokenCustomizerConfig
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.util.UUID
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.security.Principal
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

/**
 * Task 5: [AuthorizeController] & [RedisOAuth2AuthorizationServiceImpl] stateless OIDC tests.
 */
class AuthorizeControllerStatelessTest {

    private val jwtDecoder = mock(JwtDecoder::class.java)
    private val registeredClientRepository = mock(RegisteredClientRepository::class.java)
    private val authorizationService = mock(OAuth2AuthorizationService::class.java)
    private val authorizationConsentService = mock(OAuth2AuthorizationConsentService::class.java)
    private val tenantStatusGuard = mock(TenantStatusGuard::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tokenBlacklistService = mock(ITokenBlacklistService::class.java)

    private lateinit var controller: AuthorizeController
    private lateinit var mockMvc: MockMvc

    private val consentStore = ConcurrentHashMap<String, OAuth2AuthorizationConsent>()
    private val inMemoryConsentService = object : OAuth2AuthorizationConsentService {
        override fun save(authorizationConsent: OAuth2AuthorizationConsent) {
            consentStore["${authorizationConsent.registeredClientId}:${authorizationConsent.principalName}"] =
                authorizationConsent
        }

        override fun remove(authorizationConsent: OAuth2AuthorizationConsent) {
            consentStore.remove("${authorizationConsent.registeredClientId}:${authorizationConsent.principalName}")
        }

        override fun findById(registeredClientId: String, principalName: String): OAuth2AuthorizationConsent? =
            consentStore["$registeredClientId:$principalName"]
    }

    @BeforeEach
    fun setUp() {
        SecurityContextHolder.clearContext()
        consentStore.clear()
        doNothing().`when`(tenantStatusGuard).requireActive(anyLong())

        controller = AuthorizeController(
            jwtDecoder = jwtDecoder,
            registeredClientRepository = registeredClientRepository,
            authorizationService = authorizationService,
            authorizationConsentService = inMemoryConsentService,
            tenantStatusGuard = tenantStatusGuard,
            oauth2Properties = OAuth2Properties(issuerUrl = "https://api.uiam.net"),
            membershipRepository = membershipRepository,
            tokenBlacklistService = tokenBlacklistService,
        )
        val snakeMapper = JsonMapper.builder()
            .addModule(KotlinModule.Builder().build())
            .propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
            .build()
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
            .setMessageConverters(JacksonJsonHttpMessageConverter(snakeMapper))
            .build()
    }

    @AfterEach
    fun tearDown() {
        SecurityContextHolder.clearContext()
        AuthorizationServerContextHolder.resetContext()
    }

    private fun humanJwt(
        tokenValue: String = "human-token",
        userId: String = "1001",
        membershipUuid: String? = "0198c0de-0000-7000-8000-000000000101",
        tenantId: String = "10",
        tenantCode: String = "tenant-a",
        spaceId: String? = "20",
        spaceCode: String? = "default",
        tier: String? = "tenant",
        username: String = "alice",
        extra: Map<String, Any> = emptyMap(),
    ): Jwt {
        val claims = linkedMapOf<String, Any>(
            "sub" to username,
            "user_id" to userId,
            "membership_id" to userId,
            "tenant_id" to tenantId,
            "tenant_code" to tenantCode,
            "jti" to "jti-$userId",
        )
        membershipUuid?.let { claims["membership_uuid"] = it }
        spaceId?.let { claims["space_id"] = it }
        spaceCode?.let { claims["space_code"] = it }
        tier?.let { claims["tier"] = it }
        claims.putAll(extra)
        return Jwt(
            tokenValue,
            Instant.now(),
            Instant.now().plusSeconds(3600),
            mapOf("alg" to "RS256"),
            claims
        )
    }

    private fun machineJwt(tokenValue: String = "machine-token"): Jwt = Jwt(
        tokenValue,
        Instant.now(),
        Instant.now().plusSeconds(3600),
        mapOf("alg" to "RS256"),
        mapOf(
            "sub" to "m2m-client",
            "principal_type" to "machine",
            "membership_id" to "9999",
            "tenant_id" to "10",
            "tenant_code" to "tenant-a",
            "client_id" to "m2m-client",
            "azp" to "m2m-client",
            "jti" to "jti-machine",
        )
    )

    private fun setSecurityContextJwt(jwt: Jwt, authorities: List<String> = listOf("ROLE_USER")) {
        val auth = JwtAuthenticationToken(jwt, authorities.map { SimpleGrantedAuthority(it) })
        val ctx = SecurityContextHolder.createEmptyContext()
        ctx.authentication = auth
        SecurityContextHolder.setContext(ctx)
    }

    private fun client(
        id: String = "1",
        clientId: String = "tenant-a-app",
        name: String = "Tenant A App",
        tenantId: Long = 10L,
        isCrossTenant: Boolean = false,
        requireConsent: Boolean = true,
        requireProofKey: Boolean = true,
        redirectUris: Set<String> = setOf("https://app-a.example.com/callback"),
        scopes: Set<String> = setOf("openid", "profile", "email"),
    ): RegisteredClient = RegisteredClient.withId(id)
        .clientId(clientId)
        .clientName(name)
        .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
        .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
        .redirectUris { it.addAll(redirectUris) }
        .scopes { it.addAll(scopes) }
        .clientSettings(
            ClientSettings.builder()
                .requireAuthorizationConsent(requireConsent)
                .requireProofKey(requireProofKey)
                .setting("uiam.tenant_id", tenantId)
                .setting("uiam.application_id", id.toLong())
                .setting("uiam.cross_tenant", isCrossTenant)
                .build()
        )
        .tokenSettings(
            TokenSettings.builder()
                .authorizationCodeTimeToLive(Duration.ofMinutes(5))
                .build()
        )
        .build()

    @Test
    fun `validate endpoint succeeds anonymously even with expired bearer header`() {
        val app = client()
        `when`(registeredClientRepository.findByClientId("tenant-a-app")).thenReturn(app)

        mockMvc.perform(
            get("/v1/auth/authorize/validate")
                .param("client_id", "tenant-a-app")
                .param("redirect_uri", "https://app-a.example.com/callback")
                .param("scope", "openid profile")
                .header("Authorization", "Bearer expired.jwt.token")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.valid").value(true))
            .andExpect(jsonPath("$.app_name").value("Tenant A App"))
            .andExpect(jsonPath("$.requires_consent").value(false))
    }

    @Test
    fun `validate endpoint rejects invalid redirect_uri and unknown scope`() {
        val app = client()
        `when`(registeredClientRepository.findByClientId("tenant-a-app")).thenReturn(app)

        val badRedirect = controller.validateAuthorize(
            clientId = "tenant-a-app",
            redirectUri = "https://evil.example.com/cb",
            scope = "openid"
        )
        assertFalse(badRedirect.valid)
        assertNotNull(badRedirect.error)

        val badScope = controller.validateAuthorize(
            clientId = "tenant-a-app",
            redirectUri = "https://app-a.example.com/callback",
            scope = "openid admin:all"
        )
        assertFalse(badScope.valid)
        assertNotNull(badScope.error)
    }

    @Test
    fun `machine token on authorize endpoints throws 403 ACCESS_DENIED`() {
        val app = client()
        `when`(registeredClientRepository.findByClientId("tenant-a-app")).thenReturn(app)
        setSecurityContextJwt(machineJwt())

        val paramsEx = assertThrows<ProblemException> {
            controller.authorizeParams(
                clientId = "tenant-a-app",
                redirectUri = "https://app-a.example.com/callback",
                scope = "openid profile",
                authorization = null
            )
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, paramsEx.code)

        val consentEx = assertThrows<ProblemException> {
            controller.consent(
                authorization = null,
                command = ConsentProcessCommand(
                    clientId = "tenant-a-app",
                    state = "s1",
                    scope = "openid profile",
                    action = "approve"
                )
            )
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, consentEx.code)

        val authEx = assertThrows<ProblemException> {
            controller.authorize(
                authorization = null,
                request = AuthorizeReq(
                    clientId = "tenant-a-app",
                    redirectUri = "https://app-a.example.com/callback",
                    scope = "openid profile",
                    state = "s1",
                    codeChallenge = "challenge-123",
                    codeChallengeMethod = "S256"
                )
            )
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, authEx.code)
    }

    @Test
    fun `machine token via Bearer header fallback also throws 403 ACCESS_DENIED`() {
        val app = client()
        `when`(registeredClientRepository.findByClientId("tenant-a-app")).thenReturn(app)
        `when`(jwtDecoder.decode("machine-token")).thenReturn(machineJwt())

        val ex = assertThrows<ProblemException> {
            controller.authorize(
                authorization = "Bearer machine-token",
                request = AuthorizeReq(
                    clientId = "tenant-a-app",
                    redirectUri = "https://app-a.example.com/callback",
                    scope = "openid",
                    codeChallenge = "challenge-123",
                    codeChallengeMethod = "S256"
                )
            )
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)
    }

    @Test
    fun `tenant B user authorizing tenant A private client throws 403 ACCESS_DENIED while cross-tenant client succeeds`() {
        val privateTenantAClient = client(
            id = "10",
            clientId = "tenant-a-private",
            tenantId = 10L,
            isCrossTenant = false,
            requireConsent = false,
            requireProofKey = false,
            redirectUris = setOf("https://app-a.example.com/cb")
        )
        val systemCrossTenantClient = client(
            id = "1",
            clientId = "system-login-client",
            tenantId = 1L,
            isCrossTenant = true,
            requireConsent = false,
            requireProofKey = true,
            redirectUris = setOf("https://portal.uiam.net/callback")
        )
        `when`(registeredClientRepository.findByClientId("tenant-a-private")).thenReturn(privateTenantAClient)
        `when`(registeredClientRepository.findByClientId("system-login-client")).thenReturn(systemCrossTenantClient)

        val tenantBUser = humanJwt(
            userId = "2002",
            membershipUuid = "0198c0de-0000-7000-8000-000000000202",
            tenantId = "20",
            tenantCode = "tenant-b",
            username = "bob"
        )
        setSecurityContextJwt(tenantBUser)

        val paramsDenied = assertThrows<ProblemException> {
            controller.authorizeParams(
                clientId = "tenant-a-private",
                redirectUri = "https://app-a.example.com/cb",
                scope = "openid",
                authorization = null
            )
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, paramsDenied.code)

        val consentDenied = assertThrows<ProblemException> {
            controller.consent(
                authorization = null,
                command = ConsentProcessCommand(
                    clientId = "tenant-a-private",
                    scope = "openid",
                    action = "approve"
                )
            )
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, consentDenied.code)

        val authDenied = assertThrows<ProblemException> {
            controller.authorize(
                authorization = null,
                request = AuthorizeReq(
                    clientId = "tenant-a-private",
                    redirectUri = "https://app-a.example.com/cb",
                    scope = "openid"
                )
            )
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, authDenied.code)

        // Authorizing system-login-client (is_cross_tenant = true) from Tenant B succeeds!
        val paramsOk = controller.authorizeParams(
            clientId = "system-login-client",
            redirectUri = "https://portal.uiam.net/callback",
            scope = "openid profile",
            authorization = null
        )
        assertTrue(paramsOk.valid)
        assertFalse(paramsOk.requiresConsent)

        val authOk = controller.authorize(
            authorization = null,
            request = AuthorizeReq(
                clientId = "system-login-client",
                redirectUri = "https://portal.uiam.net/callback",
                scope = "openid profile",
                state = "st-cross",
                codeChallenge = "pkce-ch",
                codeChallengeMethod = "S256"
            )
        )
        assertTrue(authOk.redirectUrl.startsWith("https://portal.uiam.net/callback?code="))
        assertTrue(authOk.redirectUrl.contains("&state=st-cross"))
    }

    @Test
    fun `suspended user or client tenant rejects authorize with TENANT_DISABLED`() {
        val app = client(id = "10", clientId = "tenant-a-app", tenantId = 10L, requireConsent = false)
        `when`(registeredClientRepository.findByClientId("tenant-a-app")).thenReturn(app)
        doThrow(TenantSuspendedException(10L)).`when`(tenantStatusGuard).requireActive(10L)

        setSecurityContextJwt(humanJwt(tenantId = "10"))
        val ex = assertThrows<ProblemException> {
            controller.authorize(
                authorization = null,
                request = AuthorizeReq(
                    clientId = "tenant-a-app",
                    redirectUri = "https://app-a.example.com/callback",
                    codeChallenge = "pkce",
                    codeChallengeMethod = "S256"
                )
            )
        }
        assertEquals(ErrorCodeEnum.TENANT_DISABLED.problemCode, ex.code)
    }

    @Test
    fun `same username alice in tenant A and tenant B have isolated consents keyed by membership_uuid`() {
        val crossApp = client(
            id = "1",
            clientId = "system-login-client",
            tenantId = 1L,
            isCrossTenant = true,
            requireConsent = true,
            requireProofKey = true,
            redirectUris = setOf("https://portal.uiam.net/callback")
        )
        `when`(registeredClientRepository.findByClientId("system-login-client")).thenReturn(crossApp)

        val aliceA = humanJwt(
            userId = "1001",
            membershipUuid = "0198c0de-0000-7000-8000-0000000000a1",
            tenantId = "10",
            tenantCode = "tenant-a",
            username = "alice"
        )
        val aliceB = humanJwt(
            userId = "2001",
            membershipUuid = "0198c0de-0000-7000-8000-0000000000b1",
            tenantId = "20",
            tenantCode = "tenant-b",
            username = "alice"
        )

        // Alice in Tenant A approves consent
        setSecurityContextJwt(aliceA)
        val consentA: ConsentProcessResp = controller.consent(
            authorization = null,
            command = ConsentProcessCommand(
                clientId = "system-login-client",
                state = "st-a",
                scope = "openid profile",
                action = "approve"
            )
        )
        assertTrue(consentA.success)
        assertEquals("approved", consentA.status)
        assertNull(consentA.redirectUrl)

        val paramsA = controller.authorizeParams(
            clientId = "system-login-client",
            redirectUri = "https://portal.uiam.net/callback",
            scope = "openid profile",
            authorization = null
        )
        assertFalse(paramsA.requiresConsent)
        assertEquals(listOf("openid", "profile"), paramsA.approvedScopes.sorted())

        // Alice in Tenant B still requires consent!
        setSecurityContextJwt(aliceB)
        val paramsB = controller.authorizeParams(
            clientId = "system-login-client",
            redirectUri = "https://portal.uiam.net/callback",
            scope = "openid profile",
            authorization = null
        )
        assertTrue(paramsB.requiresConsent)
        assertTrue(paramsB.approvedScopes.isEmpty())

        // Alice B authorize without consent throws 403 ACCESS_DENIED
        val ex = assertThrows<ProblemException> {
            controller.authorize(
                authorization = null,
                request = AuthorizeReq(
                    clientId = "system-login-client",
                    redirectUri = "https://portal.uiam.net/callback",
                    scope = "openid profile",
                    state = "st-b",
                    codeChallenge = "ch-b",
                    codeChallengeMethod = "S256"
                )
            )
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)
    }

    @Test
    fun `consent deny returns status denied with validated redirect_url without persisting consent`() {
        val app = client()
        `when`(registeredClientRepository.findByClientId("tenant-a-app")).thenReturn(app)
        setSecurityContextJwt(humanJwt())

        val resp = controller.consent(
            authorization = null,
            command = ConsentProcessCommand(
                clientId = "tenant-a-app",
                state = "st-deny",
                scope = "openid profile",
                action = "deny",
                redirectUri = "https://app-a.example.com/callback"
            )
        )
        assertTrue(resp.success)
        assertEquals("denied", resp.status)
        assertEquals("https://app-a.example.com/callback?error=access_denied&state=st-deny", resp.redirectUrl)
        assertNull(inMemoryConsentService.findById("1", "0198c0de-0000-7000-8000-000000000101"))

        // Unregistered redirect_uri on deny must be rejected
        val invalidRedirectEx = assertThrows<ProblemException> {
            controller.consent(
                authorization = null,
                command = ConsentProcessCommand(
                    clientId = "tenant-a-app",
                    state = "st-deny",
                    action = "deny",
                    redirectUri = "https://evil.example.com/phish"
                )
            )
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, invalidRedirectEx.code)
    }

    @Test
    fun `authorize enforces PKCE S256 and persists OAuth2Authorization with OidcUserPrincipal and OAuth2AuthorizationRequest`() {
        val app = client(requireConsent = true, requireProofKey = true)
        `when`(registeredClientRepository.findByClientId("tenant-a-app")).thenReturn(app)

        val jwt = humanJwt(
            userId = "1001",
            membershipUuid = "0198c0de-0000-7000-8000-000000000101",
            tenantId = "10",
            tenantCode = "tenant-a",
            spaceId = "20",
            spaceCode = "default",
            tier = "tenant",
            username = "alice",
            extra = mapOf(
                "openid" to "wx-open-1",
                "unionid" to "wx-union-1",
                "identity_uuid" to "id-uuid-1"
            )
        )
        setSecurityContextJwt(jwt, listOf("ROLE_USER", "PERM_app:read"))

        controller.consent(
            authorization = null,
            command = ConsentProcessCommand(
                clientId = "tenant-a-app",
                scope = "openid profile",
                action = "approve"
            )
        )

        // Missing code_challenge when requireProofKey=true -> 400
        val missingPkce = assertThrows<ProblemException> {
            controller.authorize(
                authorization = null,
                request = AuthorizeReq(
                    clientId = "tenant-a-app",
                    redirectUri = "https://app-a.example.com/callback",
                    scope = "openid profile",
                    codeChallenge = null,
                    codeChallengeMethod = "S256"
                )
            )
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, missingPkce.code)

        // plain PKCE method rejected when requireProofKey=true -> 400
        val plainPkce = assertThrows<ProblemException> {
            controller.authorize(
                authorization = null,
                request = AuthorizeReq(
                    clientId = "tenant-a-app",
                    redirectUri = "https://app-a.example.com/callback",
                    scope = "openid profile",
                    codeChallenge = "plain-verifier",
                    codeChallengeMethod = "plain"
                )
            )
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, plainPkce.code)

        // Valid S256 request persists full SAS OAuth2Authorization
        val resp = controller.authorize(
            authorization = null,
            request = AuthorizeReq(
                clientId = "tenant-a-app",
                redirectUri = "https://app-a.example.com/callback",
                scope = "openid profile",
                state = "st-1",
                codeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                codeChallengeMethod = "S256",
                nonce = "nonce-xyz",
                resource = "https://mcp.example.com"
            )
        )
        assertTrue(resp.redirectUrl.startsWith("https://app-a.example.com/callback?code="))
        assertTrue(resp.redirectUrl.contains("&state=st-1"))

        val captor = ArgumentCaptor.forClass(OAuth2Authorization::class.java)
        verify(authorizationService).save(captor.capture() ?: dummyAuthz(app))
        val saved = captor.value!!

        // 2A: principalName is membershipUuid, while OidcUserPrincipal.username is "alice"
        assertEquals("0198c0de-0000-7000-8000-000000000101", saved.principalName)
        assertEquals(setOf("openid", "profile"), saved.authorizedScopes)

        val authAttr = saved.getAttribute<Authentication>(Principal::class.java.name)
        assertNotNull(authAttr)
        val principal = authAttr!!.principal as OidcUserPrincipal
        assertEquals("alice", principal.username)
        assertEquals("0198c0de-0000-7000-8000-000000000101", principal.membershipUuid)
        assertEquals("1001", principal.userId)
        assertEquals("10", principal.tenantId)
        assertEquals("tenant-a", principal.tenantCode)
        assertEquals("20", principal.spaceId)

        val details = authAttr.details as Map<*, *>
        assertEquals("1001", details["user_id"])
        assertEquals("1001", details["membership_id"])
        assertEquals("0198c0de-0000-7000-8000-000000000101", details["membership_uuid"])
        assertEquals("10", details["tenant_id"])
        assertEquals("tenant-a", details["tenant_code"])
        assertEquals("20", details["space_id"])
        assertEquals("default", details["space_code"])
        assertEquals("tenant", details["tier"])
        assertEquals("wx-open-1", details["openid"])
        assertEquals("wx-union-1", details["unionid"])
        assertEquals("id-uuid-1", details["identity_uuid"])

        val authzReq = saved.getAttribute<OAuth2AuthorizationRequest>(OAuth2AuthorizationRequest::class.java.name)
        assertNotNull(authzReq)
        assertEquals("https://api.uiam.net/oidc/authorize", authzReq!!.authorizationUri)
        assertEquals("tenant-a-app", authzReq.clientId)
        assertEquals("https://app-a.example.com/callback", authzReq.redirectUri)
        assertEquals(setOf("openid", "profile"), authzReq.scopes)
        assertEquals("st-1", authzReq.state)
        assertEquals("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", authzReq.additionalParameters[PkceParameterNames.CODE_CHALLENGE])
        assertEquals("S256", authzReq.additionalParameters[PkceParameterNames.CODE_CHALLENGE_METHOD])
        assertEquals("nonce-xyz", authzReq.additionalParameters[OidcParameterNames.NONCE])
        assertEquals("https://mcp.example.com", authzReq.additionalParameters[ResourceIndicators.REQUEST_PARAM])

        val codeToken = saved.getToken(OAuth2AuthorizationCode::class.java)
        assertNotNull(codeToken)
        assertTrue(codeToken!!.isActive)
    }

    @Test
    fun `authorize falls back to MembershipRepository when membership_uuid claim is absent in JWT`() {
        val app = client(requireConsent = false, requireProofKey = false)
        `when`(registeredClientRepository.findByClientId("tenant-a-app")).thenReturn(app)
        `when`(membershipRepository.findMembershipById(1001L)).thenReturn(
            MembershipEntity(
                id = 1001L,
                uuid = "0198c0de-0000-7000-8000-000000009999",
                tenantId = 10L,
                spaceId = 20L,
                username = "alice"
            )
        )
        setSecurityContextJwt(humanJwt(membershipUuid = null))

        controller.authorize(
            authorization = null,
            request = AuthorizeReq(
                clientId = "tenant-a-app",
                redirectUri = "https://app-a.example.com/callback",
                scope = "openid"
            )
        )

        val captor = ArgumentCaptor.forClass(OAuth2Authorization::class.java)
        verify(authorizationService).save(captor.capture() ?: dummyAuthz(app))
        assertEquals("0198c0de-0000-7000-8000-000000009999", captor.value!!.principalName)
    }

    @Test
    fun `RedisOAuth2AuthorizationServiceImpl round-trips OAuth2Authorization with OidcUserPrincipal and OAuth2AuthorizationRequest`() {
        val app = client(requireConsent = false, requireProofKey = true)
        `when`(registeredClientRepository.findById("1")).thenReturn(app)
        `when`(registeredClientRepository.findByClientId("tenant-a-app")).thenReturn(app)

        val hashes = ConcurrentHashMap<String, MutableMap<String, String>>()
        val values = ConcurrentHashMap<String, String>()

        @Suppress("UNCHECKED_CAST")
        val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, String>

        @Suppress("UNCHECKED_CAST")
        val hashOps = mock(HashOperations::class.java) as HashOperations<String, String, String>

        @Suppress("UNCHECKED_CAST")
        val valueOps = mock(ValueOperations::class.java) as ValueOperations<String, String>
        `when`(redisTemplate.opsForHash<String, String>()).thenReturn(hashOps)
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)

        `when`(
            hashOps.putAll(
                any(String::class.java) ?: "",
                any<Map<String, String>>() ?: emptyMap()
            )
        )
            .thenAnswer { inv ->
                val k = inv.getArgument<String>(0)
                @Suppress("UNCHECKED_CAST")
                val m = inv.getArgument<Map<String, String>>(1)
                hashes.computeIfAbsent(k) { ConcurrentHashMap<String, String>() }.putAll(m)
                Unit
            }
        `when`(hashOps.entries(any(String::class.java) ?: "")).thenAnswer { inv ->
            hashes[inv.getArgument<String>(0)]?.toMap() ?: emptyMap<String, String>()
        }
        `when`(valueOps.set(any(String::class.java) ?: "", any(String::class.java) ?: "", any(Duration::class.java) ?: Duration.ZERO))
            .thenAnswer { inv ->
                values[inv.getArgument(0)] = inv.getArgument(1)
                Unit
            }
        `when`(valueOps.get(any(String::class.java) ?: "")).thenAnswer { inv ->
            values[inv.getArgument<String>(0)]
        }

        val redisAuthzService = RedisOAuth2AuthorizationServiceImpl(redisTemplate, registeredClientRepository)
        val controllerWithRedis = AuthorizeController(
            jwtDecoder = jwtDecoder,
            registeredClientRepository = registeredClientRepository,
            authorizationService = redisAuthzService,
            authorizationConsentService = inMemoryConsentService,
            tenantStatusGuard = tenantStatusGuard,
            oauth2Properties = OAuth2Properties(issuerUrl = "https://api.uiam.net"),
            membershipRepository = membershipRepository,
            tokenBlacklistService = tokenBlacklistService,
        )

        val jwt = humanJwt(
            userId = "1001",
            membershipUuid = "0198c0de-0000-7000-8000-000000000101",
            tenantId = "10",
            tenantCode = "tenant-a",
            spaceId = "20",
            spaceCode = "default",
            tier = "tenant",
            username = "alice",
            extra = mapOf("identity_uuid" to "id-uuid-1")
        )
        setSecurityContextJwt(jwt)

        val resp = controllerWithRedis.authorize(
            authorization = null,
            request = AuthorizeReq(
                clientId = "tenant-a-app",
                redirectUri = "https://app-a.example.com/callback",
                scope = "openid profile",
                state = "st-redis",
                codeChallenge = "challenge-redis",
                codeChallengeMethod = "S256",
                nonce = "nonce-redis",
                resource = "https://mcp.example.com"
            )
        )
        val code = resp.redirectUrl.substringAfter("code=").substringBefore("&")

        val restored = redisAuthzService.findByToken(code, OAuth2TokenType(OAuth2ParameterNames.CODE))
        assertNotNull(restored, "RedisOAuth2AuthorizationServiceImpl 应能反序列化 OidcUserPrincipal 与 OAuth2AuthorizationRequest")
        assertEquals("0198c0de-0000-7000-8000-000000000101", restored!!.principalName)
        assertEquals(setOf("openid", "profile"), restored.authorizedScopes)

        val restoredAuth = restored.getAttribute<Authentication>(Principal::class.java.name)
        assertNotNull(restoredAuth)
        val restoredPrincipal = restoredAuth!!.principal as OidcUserPrincipal
        assertEquals("alice", restoredPrincipal.username)
        assertEquals("0198c0de-0000-7000-8000-000000000101", restoredPrincipal.membershipUuid)
        assertEquals("1001", restoredPrincipal.userId)
        val restoredDetails = restoredAuth.details as Map<*, *>
        assertEquals("id-uuid-1", restoredDetails["identity_uuid"])

        val restoredReq = restored.getAttribute<OAuth2AuthorizationRequest>(OAuth2AuthorizationRequest::class.java.name)
        assertNotNull(restoredReq)
        assertEquals("nonce-redis", restoredReq!!.additionalParameters[OidcParameterNames.NONCE])
        assertEquals("https://mcp.example.com", restoredReq.additionalParameters[ResourceIndicators.REQUEST_PARAM])
        assertEquals("challenge-redis", restoredReq.additionalParameters[PkceParameterNames.CODE_CHALLENGE])

        // Verify SAS OAuth2AuthorizationCodeAuthenticationProvider can exchange the restored authorization
        // and persist access/refresh/id tokens back into RedisOAuth2AuthorizationServiceImpl!
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val rsaKey = RSAKey.Builder(kp.public as RSAPublicKey)
            .privateKey(kp.private as RSAPrivateKey)
            .keyID("test-kid")
            .build()
        val jwtEncoder: JwtEncoder = NimbusJwtEncoder(ImmutableJWKSet<SecurityContext>(JWKSet(rsaKey)))
        val emptyProvider = object : MockDataProvider {
            override fun execute(ctx: MockExecuteContext): Array<MockResult> = arrayOf(MockResult(0, null))
        }
        val dsl = DSL.using(MockConnection(emptyProvider), SQLDialect.MYSQL)
        val customizer = JwtTokenCustomizerConfig(dsl).jwtTokenCustomizer()
        val jwtGenerator = JwtGenerator(jwtEncoder).apply { setJwtCustomizer(customizer) }
        val tokenGenerator = DelegatingOAuth2TokenGenerator(
            jwtGenerator,
            OAuth2AccessTokenGenerator(),
            OAuth2RefreshTokenGenerator()
        )
        val provider = OAuth2AuthorizationCodeAuthenticationProvider(redisAuthzService, tokenGenerator)
        val settings = AuthorizationServerSettings.builder().issuer("https://api.uiam.net").build()
        AuthorizationServerContextHolder.setContext(object : AuthorizationServerContext {
            override fun getIssuer(): String = "https://api.uiam.net"
            override fun getAuthorizationServerSettings(): AuthorizationServerSettings = settings
        })

        val clientAuth = OAuth2ClientAuthenticationToken(app, ClientAuthenticationMethod.NONE, null)
        val authResult = provider.authenticate(
            OAuth2AuthorizationCodeAuthenticationToken(
                code,
                clientAuth,
                "https://app-a.example.com/callback",
                mapOf(PkceParameterNames.CODE_VERIFIER to "dummy")
            )
        ) as org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken

        val idTokenJwt = authResult.additionalParameters[OidcParameterNames.ID_TOKEN] as String
        assertTrue(idTokenJwt.isNotBlank())
        val parsedIdClaims = com.nimbusds.jwt.JWTParser.parse(idTokenJwt).jwtClaimsSet
        assertEquals("alice", parsedIdClaims.subject)
        assertEquals("nonce-redis", parsedIdClaims.getStringClaim("nonce"))

        val parsedAccessClaims = com.nimbusds.jwt.JWTParser.parse(authResult.accessToken.tokenValue).jwtClaimsSet
        assertEquals("alice", parsedAccessClaims.subject)
        assertEquals("0198c0de-0000-7000-8000-000000000101", parsedAccessClaims.getStringClaim("membership_uuid"))
        assertEquals("1001", parsedAccessClaims.getStringClaim("user_id"))
        assertEquals("10", parsedAccessClaims.getStringClaim("tenant_id"))
        assertEquals("https://mcp.example.com", parsedAccessClaims.audience.single())

        val afterExchange = redisAuthzService.findByToken(
            authResult.accessToken.tokenValue,
            OAuth2TokenType.ACCESS_TOKEN
        )
        assertNotNull(afterExchange)
        assertTrue(afterExchange!!.getToken(OAuth2AuthorizationCode::class.java)!!.isInvalidated)
        assertNotNull(afterExchange.getToken(OidcIdToken::class.java))
        assertNotNull(afterExchange.getToken(OAuth2AccessToken::class.java))
        // Public client (ClientAuthenticationMethod.NONE) does not receive a refresh_token per SAS 7 OAuth 2.1
        assertNull(afterExchange.getToken(OAuth2RefreshToken::class.java))

        // Also verify confidential client refresh_token round-trips through RedisOAuth2AuthorizationServiceImpl
        val confidentialClient = RegisteredClient.withId("2")
            .clientId("conf-app")
            .clientName("Conf App")
            .clientSecret("{noop}secret")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
            .redirectUri("https://conf.example.com/callback")
            .scope("openid")
            .scope("profile")
            .clientSettings(
                ClientSettings.builder()
                    .requireAuthorizationConsent(false)
                    .requireProofKey(false)
                    .setting("uiam.tenant_id", 10L)
                    .setting("uiam.cross_tenant", false)
                    .build()
            )
            .tokenSettings(TokenSettings.builder().build())
            .build()
        `when`(registeredClientRepository.findById("2")).thenReturn(confidentialClient)
        `when`(registeredClientRepository.findByClientId("conf-app")).thenReturn(confidentialClient)

        val confResp = controllerWithRedis.authorize(
            authorization = null,
            request = AuthorizeReq(
                clientId = "conf-app",
                redirectUri = "https://conf.example.com/callback",
                scope = "openid profile",
                state = "st-conf"
            )
        )
        val confCode = confResp.redirectUrl.substringAfter("code=").substringBefore("&")
        val confClientAuth = OAuth2ClientAuthenticationToken(
            confidentialClient,
            ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
            "secret"
        )
        val confExchange = provider.authenticate(
            OAuth2AuthorizationCodeAuthenticationToken(
                confCode,
                confClientAuth,
                "https://conf.example.com/callback",
                emptyMap()
            )
        ) as org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken
        assertNotNull(confExchange.refreshToken)
        val restoredByRefresh = redisAuthzService.findByToken(
            confExchange.refreshToken!!.tokenValue,
            OAuth2TokenType.REFRESH_TOKEN
        )
        assertNotNull(restoredByRefresh)
        assertEquals("0198c0de-0000-7000-8000-000000000101", restoredByRefresh!!.principalName)
        assertEquals("alice", (restoredByRefresh.getAttribute<Authentication>(Principal::class.java.name)!!.principal as OidcUserPrincipal).username)
    }

    @Test
    fun `mockMvc binds snake_case consent and authorize requests and serializes snake_case responses`() {
        val app = client(requireConsent = true, requireProofKey = true)
        `when`(registeredClientRepository.findByClientId("tenant-a-app")).thenReturn(app)
        setSecurityContextJwt(humanJwt())

        mockMvc.perform(
            get("/v1/auth/authorize/params")
                .param("client_id", "tenant-a-app")
                .param("redirect_uri", "https://app-a.example.com/callback")
                .param("scope", "openid profile")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.valid").value(true))
            .andExpect(jsonPath("$.requires_consent").value(true))

        mockMvc.perform(
            post("/v1/auth/consent")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"client_id":"tenant-a-app","state":"st-http","scope":"openid","action":"approve"}""")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.status").value("approved"))

        // Partial consent check: openid approved, profile still missing
        mockMvc.perform(
            get("/v1/auth/authorize/params")
                .param("client_id", "tenant-a-app")
                .param("redirect_uri", "https://app-a.example.com/callback")
                .param("scope", "openid profile")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.requires_consent").value(true))
            .andExpect(jsonPath("$.approved_scopes[0]").value("openid"))

        // Incremental approve for profile
        mockMvc.perform(
            post("/v1/auth/consent")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"client_id":"tenant-a-app","state":"st-http","scope":"profile","action":"approve"}""")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.status").value("approved"))

        // Deny with redirect_uri
        mockMvc.perform(
            post("/v1/auth/consent")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""{"client_id":"tenant-a-app","state":"st-http","action":"deny","redirect_uri":"https://app-a.example.com/callback"}""")
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.success").value(true))
            .andExpect(jsonPath("$.status").value("denied"))
            .andExpect(jsonPath("$.redirect_url").value("https://app-a.example.com/callback?error=access_denied&state=st-http"))

        // Authorize via HTTP
        mockMvc.perform(
            post("/v1/auth/authorize")
                .contentType(MediaType.APPLICATION_JSON)
                .content(
                    """{
                    "client_id":"tenant-a-app",
                    "redirect_uri":"https://app-a.example.com/callback",
                    "scope":"openid profile",
                    "state":"st-http",
                    "code_challenge":"ch-http",
                    "code_challenge_method":"S256",
                    "nonce":"nonce-http",
                    "resource":"https://mcp.example.com"
                }"""
                )
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.redirect_url").exists())
    }

    @Test
    fun `unauthenticated and blacklisted fallback requests throw 401`() {
        val unauthEx = assertThrows<ProblemException> {
            controller.authorizeParams("tenant-a-app", "https://app-a.example.com/callback", "openid", null)
        }
        assertEquals(ErrorCodeEnum.AUTHENTICATION_FAILED.problemCode, unauthEx.code)

        `when`(jwtDecoder.decode("revoked-token")).thenReturn(humanJwt(tokenValue = "revoked-token"))
        `when`(tokenBlacklistService.isBlacklisted("jti-1001")).thenReturn(true)

        val revokedEx = assertThrows<ProblemException> {
            controller.authorizeParams(
                "tenant-a-app",
                "https://app-a.example.com/callback",
                "openid",
                "Bearer revoked-token"
            )
        }
        assertEquals(ErrorCodeEnum.TOKEN_REVOKED.problemCode, revokedEx.code)
    }

    private fun dummyAuthz(client: RegisteredClient): OAuth2Authorization =
        OAuth2Authorization.withRegisteredClient(client)
            .principalName("dummy")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .build()
}
