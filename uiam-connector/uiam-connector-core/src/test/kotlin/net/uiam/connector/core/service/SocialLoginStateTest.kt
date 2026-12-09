package net.uiam.connector.core.service

import java.time.Duration
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import org.springframework.http.HttpStatus
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.service.IBridgeTicketService
import net.uiam.authn.service.IFlowBackfillService
import net.uiam.connector.core.api.ConnectorConfig
import net.uiam.connector.core.api.ConnectorProvider
import net.uiam.connector.core.api.LoginMode
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.api.TokenResult
import net.uiam.connector.core.controller.ConnectorRedirectCallbackController
import net.uiam.connector.core.domain.entity.ConnectorConfigEntity
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.repository.SpaceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.json.JsonMapper

class SocialLoginStateTest {

    private class FakeConfig : ConnectorConfig()

    private val redisValues = linkedMapOf<String, Any>()
    private val mapper = JsonMapper.builder().findAndAddModules().build()

    private lateinit var configService: ConnectorConfigService
    private lateinit var identityService: SocialIdentityService
    private lateinit var tokenIssuer: SocialTokenService
    private lateinit var spaceRepository: SpaceRepository
    private lateinit var redisTemplate: RedisTemplate<String, Any>
    private lateinit var service: SocialLoginService

    @BeforeTest
    fun setUp() {
        redisValues.clear()
        configService = mock(ConnectorConfigService::class.java)
        identityService = mock(SocialIdentityService::class.java)
        tokenIssuer = mock(SocialTokenService::class.java)
        spaceRepository = mock(SpaceRepository::class.java)
        redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, Any>

        @Suppress("UNCHECKED_CAST")
        val valueOps = mock(ValueOperations::class.java) as ValueOperations<String, Any>
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        `when`(valueOps.set(anyString(), any(), any(Duration::class.java))).thenAnswer { inv ->
            redisValues[inv.getArgument<String>(0)] = inv.getArgument<Any>(1)
            Unit
        }
        `when`(valueOps.get(anyString())).thenAnswer { inv -> redisValues[inv.getArgument<String>(0)] }
        `when`(valueOps.getAndDelete(anyString())).thenAnswer { inv ->
            redisValues.remove(inv.getArgument<String>(0))
        }
        `when`(redisTemplate.delete(anyString())).thenAnswer { inv ->
            redisValues.remove(inv.getArgument<String>(0)) != null
        }

        service = SocialLoginService().apply {
            this.configService = this@SocialLoginStateTest.configService
            this.identityService = this@SocialLoginStateTest.identityService
            this.redisTemplate = this@SocialLoginStateTest.redisTemplate
            this.tokenIssuer = this@SocialLoginStateTest.tokenIssuer
            this.spaceRepository = this@SocialLoginStateTest.spaceRepository
            this.eventPublisher = mock(ApplicationEventPublisher::class.java)
        }
    }

    private fun stubGithubProvider(redirectUri: String, code: String): Pair<ConnectorProvider, AuthTokenResp> {
        val provider = mock(ConnectorProvider::class.java)
        val config = FakeConfig()
        val entity = ConnectorConfigEntity(id = 1L, spaceId = 5L, connectorType = "github", enabled = true)
        `when`(configService.getEnabledConfigOrThrow(5L, "github")).thenReturn(entity to provider)
        `when`(configService.parseConfig(entity, provider)).thenReturn(config)
        `when`(provider.getLoginMode()).thenReturn(LoginMode.REDIRECT)
        `when`(provider.getEmbeddedSdkUrl()).thenReturn(null)
        `when`(provider.getEmbeddedLoginParams(config)).thenReturn(emptyMap())
        `when`(provider.getAuthorizationUrl(eq(config) ?: config, eq(redirectUri) ?: redirectUri, anyString())).thenAnswer { inv ->
            "https://github.com/login/oauth/authorize?redirect_uri=$redirectUri&state=${inv.getArgument<String>(2)}"
        }

        val tokenResult = TokenResult(accessToken = "gh-at", openId = "gh-user-1")
        val socialUser = SocialUserInfo(providerUserId = "gh-user-1", nickname = "Alice")
        `when`(provider.exchangeToken(config, code, redirectUri)).thenReturn(tokenResult)
        `when`(provider.getUserInfo(config, tokenResult)).thenReturn(socialUser)

        val space = SpaceEntity(id = 5L, tenantId = 10L, code = "default", tier = "tenant", mode = "ciam")
        val tenant = TenantEntity(id = 10L, code = "acme", name = "Acme")
        val membership = MembershipEntity(id = 77L, tenantId = 10L, spaceId = 5L, username = "alice", identityId = 999L)
        val identity = SocialIdentityEntity(id = 1L, uuid = "si-1", userId = 999L, connectorType = "github", providerUserId = "gh-user-1")
        val issuedToken = AuthTokenResp(accessToken = "uiam-jwt", expiresIn = 3600L)

        `when`(spaceRepository.findSpaceById(5L)).thenReturn(space)
        `when`(identityService.findByProviderUserId("github", "gh-user-1")).thenReturn(identity)
        `when`(tokenIssuer.resolveSession(5L, 999L)).thenReturn(SocialTokenService.SocialSession(space, tenant, membership))
        `when`(tokenIssuer.issue(space, tenant, membership, "si-1", socialUser)).thenReturn(issuedToken)

        return provider to issuedToken
    }

    @Test
    fun `getAuthorizationInfo stores JSON metadata and handleCallbackByState consumes without spaceId`() {
        val staticRedirectUri = "http://localhost:8081/v1/connectors/github/redirect-callback"
        val (provider, issuedToken) = stubGithubProvider(staticRedirectUri, "code-1")

        val info = service.getAuthorizationInfo(5L, "github", staticRedirectUri, flowToken = "ftok-123")
        val storedRaw = redisValues["oauth:state:${info.state}"] as? String
        assertNotNull(storedRaw)
        val json = mapper.readTree(storedRaw)
        assertEquals("github", json.get("connectorType").asString())
        assertEquals(5L, json.get("spaceId").asLong())
        assertEquals(staticRedirectUri, json.get("redirectUri").asString())
        assertEquals("ftok-123", json.get("flowToken").asString())

        val (outcome, flowToken) = service.handleCallbackByState(info.state, "github", "code-1", fallbackSpaceId = null)
        assertEquals(issuedToken, outcome.token)
        assertEquals("ftok-123", flowToken)
        verify(provider).exchangeToken(any(ConnectorConfig::class.java) ?: FakeConfig(), anyString(), anyString())
        assertNull(redisValues["oauth:state:${info.state}"], "one-time state must be removed after consumption")

        val replay = assertThrows<ProblemException> {
            service.handleCallbackByState(info.state, "github", "code-1")
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, replay.code)
    }

    @Test
    fun `handleCallbackByState supports legacy colon-delimited state string`() {
        val (_, issuedToken) = stubGithubProvider("", "code-legacy")
        redisValues["oauth:state:legacy-1"] = "github:5"

        val (outcome, flowToken) = service.handleCallbackByState("legacy-1", "github", "code-legacy")
        assertEquals(issuedToken, outcome.token)
        assertNull(flowToken)
    }

    @Test
    fun `redirectCallback works without space_id query param and redirects 302 to portal base url`() {
        val staticRedirectUri = "http://localhost:8081/v1/connectors/github/redirect-callback"
        val (_, issuedToken) = stubGithubProvider(staticRedirectUri, "code-s1")

        val info = service.getAuthorizationInfo(5L, "github", staticRedirectUri, flowToken = "ftok-s1")

        val bridgeTicketService = mock(IBridgeTicketService::class.java)
        val flowBackfill = mock(IFlowBackfillService::class.java)
        val continuation = FlowInstanceResp(flowToken = "ftok-s1", state = "PENDING")
        `when`(flowBackfill.recordPrimaryFactorLenient("ftok-s1", 77L, 77L)).thenReturn(continuation)
        `when`(bridgeTicketService.issueWithFlow(issuedToken, continuation)).thenReturn("bridge-s1")

        val controller = ConnectorRedirectCallbackController().apply {
            this.loginService = this@SocialLoginStateTest.service
            this.spaceRepository = this@SocialLoginStateTest.spaceRepository
            this.bridgeTicketService = bridgeTicketService
            this.flowBackfill = flowBackfill
            this.portalBaseUrl = "https://auth.uiam.net"
        }

        val resp = controller.redirectCallback(
            type = "github",
            spaceId = null,
            code = "code-s1",
            state = info.state,
            redirectUri = null,
            flowToken = null,
        )

        assertEquals(HttpStatus.FOUND, resp.statusCode)
        val location = resp.headers.location?.toString().orEmpty()
        assertTrue(location.startsWith("https://auth.uiam.net/login?bridge=bridge-s1"))
        verify(flowBackfill).recordPrimaryFactorLenient("ftok-s1", 77L, 77L)

        // Error redirect also points to portalBaseUrl
        val failedResp = controller.redirectCallback(
            type = "github",
            spaceId = null,
            code = "code-s1",
            state = "missing-state",
            redirectUri = null,
            flowToken = null,
        )
        assertEquals(HttpStatus.FOUND, failedResp.statusCode)
        assertEquals("https://auth.uiam.net/login?error=social_callback_failed", failedResp.headers.location?.toString())
    }

    @Test
    fun `handleCallbackByState rejects mismatched connectorType or fallbackSpaceId`() {
        val staticRedirectUri = "http://localhost:8081/v1/connectors/github/redirect-callback"
        stubGithubProvider(staticRedirectUri, "code-1")

        val info1 = service.getAuthorizationInfo(5L, "github", staticRedirectUri)
        val wrongType = assertThrows<ProblemException> {
            service.handleCallbackByState(info1.state, "google", "code-1")
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, wrongType.code)

        val info2 = service.getAuthorizationInfo(5L, "github", staticRedirectUri)
        val wrongSpace = assertThrows<ProblemException> {
            service.handleCallbackByState(info2.state, "github", "code-1", fallbackSpaceId = 999L)
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, wrongSpace.code)
    }

    @Test
    fun `handleCallback and handleBind accept new JSON state metadata`() {
        val staticRedirectUri = "http://localhost:8081/v1/connectors/github/redirect-callback"
        val (_, issuedToken) = stubGithubProvider(staticRedirectUri, "code-json")

        val info1 = service.getAuthorizationInfo(5L, "github", staticRedirectUri, flowToken = "ft-1")
        val outcome = service.handleCallback(5L, "github", "code-json", "", info1.state)
        assertEquals(issuedToken, outcome.token)

        val info2 = service.getAuthorizationInfo(5L, "github", staticRedirectUri)
        val bound = SocialIdentityEntity(id = 2L, uuid = "si-2", userId = 999L, connectorType = "github", providerUserId = "gh-user-1")
        `when`(identityService.bind(999L, "github", SocialUserInfo(providerUserId = "gh-user-1", nickname = "Alice")))
            .thenReturn(bound)
        val bindResult = service.handleBind(5L, 999L, "github", "code-json", staticRedirectUri, info2.state)
        assertEquals("si-2", bindResult.uuid)
    }
}
