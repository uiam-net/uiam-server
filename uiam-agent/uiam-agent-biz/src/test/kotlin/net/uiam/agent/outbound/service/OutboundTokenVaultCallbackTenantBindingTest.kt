package net.uiam.agent.outbound.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import net.uiam.agent.outbound.client.OutboundOAuthHttpClient
import net.uiam.agent.outbound.client.OutboundOAuthTokenResponse
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.outbound.repository.OutboundGrantRepository
import net.uiam.agent.outbound.repository.OutboundProviderRecord
import net.uiam.agent.outbound.repository.OutboundProviderRepository
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.service.security.SecretEncryptionService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 3LO 浏览器回调的租户上下文绑定测试（embedded task-3 review fix）。
 *
 * `GET /v1/outbound-oauth/callback` 是 permitAll 的浏览器重定向端点（P0 豁免面）：
 * 浏览器不带 JWT 也不带租户头，SpaceContextFilter 恢复不出租户，RequestContext 到达
 * [OutboundTokenVaultService.completeOAuthCallback] 时为空——tenant-scoped 查询的
 * `andTenantIdIfScoped` 退化为无租户谓词（DETECT_THROW 模式直接
 * TenantFilterViolationException）。修复：completeOAuthCallback 在 consume(state) 之后
 * 以 state 载荷里的 tenantId 绑定租户上下文（snapshot/restore 范式，finally 恢复，
 * 异常路径同样不泄漏）。
 *
 * 既有的 vault 测试全部预置 RequestContext.setTenant（掩盖了空上下文形态），本类
 * 特意以空上下文/异租户外层上下文驱动，断言 provider 查询在调用时刻观测到的租户。
 */
class OutboundTokenVaultCallbackTenantBindingTest {

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    @Test
    fun `empty-context browser callback binds tenant from state payload during provider lookup and clears after`() {
        val fixture = Fixture()
        fixture.stubHappyPath()
        assertNull(RequestContext.getTenantId(), "前置条件：浏览器回调进入时 RequestContext 必须为空")

        val start = fixture.service.startOAuthAuthorize(STATE_TENANT_ID, MEMBERSHIP_ID, PROVIDER_CODE)
        val state = start.authorizeUrl.substringAfter("state=").substringBefore("&")

        fixture.service.completeOAuthCallback("auth-code-1", state)

        // findById 在回调内被调用两次（completeOAuthCallback 的 provider 查询 + toGrantResp），
        // 每次都必须观测到 state 载荷的 tenantId，而非 null/无谓词
        assertEquals(
            listOf(STATE_TENANT_ID, STATE_TENANT_ID),
            fixture.tenantIdsSeenAtProviderLookup,
            "provider 查询必须运行在 state 载荷绑定的租户上下文中",
        )
        assertNull(RequestContext.getTenantId(), "回调返回后租户上下文必须恢复（清空态）")
        assertEquals("", RequestContext.getTenantCode())
    }

    @Test
    fun `callback binds state tenant over pre-existing outer context and restores the outer context`() {
        val fixture = Fixture()
        fixture.stubHappyPath()
        RequestContext.setTenant(OUTER_TENANT_ID, OUTER_TENANT_CODE)

        val start = fixture.service.startOAuthAuthorize(STATE_TENANT_ID, MEMBERSHIP_ID, PROVIDER_CODE)
        val state = start.authorizeUrl.substringAfter("state=").substringBefore("&")

        fixture.service.completeOAuthCallback("auth-code-1", state)

        // 谓词观测的是 state 载荷租户（state 是授权时的可信绑定），不是外层残留上下文
        assertEquals(
            listOf(STATE_TENANT_ID, STATE_TENANT_ID),
            fixture.tenantIdsSeenAtProviderLookup,
        )
        // snapshot/restore：外层请求自身的上下文原样恢复，不被 clear 也不被回调租户污染
        assertEquals(OUTER_TENANT_ID, RequestContext.getTenantId())
        assertEquals(OUTER_TENANT_CODE, RequestContext.getTenantCode())
    }

    @Test
    fun `callback failure path also restores context`() {
        val fixture = Fixture()
        fixture.stubHappyPath(providerLookupReturnsNull = true)
        assertNull(RequestContext.getTenantId())

        val start = fixture.service.startOAuthAuthorize(STATE_TENANT_ID, MEMBERSHIP_ID, PROVIDER_CODE)
        val state = start.authorizeUrl.substringAfter("state=").substringBefore("&")

        assertThrows(ProblemException::class.java) {
            fixture.service.completeOAuthCallback("auth-code-1", state)
        }

        assertNull(RequestContext.getTenantId(), "回调失败路径同样不得泄漏租户上下文")
        assertEquals(listOf(STATE_TENANT_ID), fixture.tenantIdsSeenAtProviderLookup)
    }

    private class Fixture {

        val providerRepository = Mockito.mock(OutboundProviderRepository::class.java)
        private val grantRepository = Mockito.mock(OutboundGrantRepository::class.java)
        private val agentIdentityRepository = Mockito.mock(AgentIdentityRepository::class.java)
        private val httpClient = Mockito.mock(OutboundOAuthHttpClient::class.java)
        private val secretEncryptionService = Mockito.mock(SecretEncryptionService::class.java)

        // 真实 adminService（挂同一批 mock）：toGrantResp 是纯映射，非 open 方法不可 stub
        private val adminService = OutboundProviderAdminService(
            providerRepository,
            grantRepository,
            Mockito.mock(OutboundToolAuthzRepository::class.java),
            agentIdentityRepository,
            secretEncryptionService
        )

        private val stateStore = OutboundOAuthStateStore(null)

        val service = OutboundTokenVaultService(
            providerRepository = providerRepository,
            grantRepository = grantRepository,
            agentIdentityRepository = agentIdentityRepository,
            stateStore = stateStore,
            httpClient = httpClient,
            secretEncryptionService = secretEncryptionService,
            adminService = adminService,
            jwtEncoderProvider = null,
            issuerUrl = ISSUER_URL,
            outboundPublicBaseUrl = ""
        )

        /** 每次 findById 调用时刻观测到的 RequestContext.getTenantId()（thenAnswer 捕获模式，见 PublicBaseUrlTest） */
        val tenantIdsSeenAtProviderLookup = mutableListOf<Long>()

        fun stubHappyPath(providerLookupReturnsNull: Boolean = false) {
            val provider = provider()
            `when`(providerRepository.findByCode(STATE_TENANT_ID, PROVIDER_CODE)).thenReturn(provider)
            `when`(providerRepository.findById(PROVIDER_ID)).thenAnswer { _ ->
                RequestContext.getTenantId()?.let(tenantIdsSeenAtProviderLookup::add)
                if (providerLookupReturnsNull) null else provider
            }
            `when`(httpClient.exchangeToken(any(), any())).thenReturn(
                OutboundOAuthTokenResponse(accessToken = "at-1", tokenType = "Bearer")
            )
            `when`(secretEncryptionService.encrypt("at-1")).thenReturn("enc:v1:test")
        }

        private fun provider(): OutboundProviderRecord = OutboundProviderRecord(
            id = PROVIDER_ID,
            tenantId = STATE_TENANT_ID,
            code = PROVIDER_CODE,
            providerType = "OAUTH2_AUTH_CODE",
            status = 1,
            authorizationUrl = AUTHORIZATION_URL,
            tokenUrl = TOKEN_URL,
            clientId = "feishu-cid"
        )
    }

    companion object {
        private const val ISSUER_URL = "http://uiam:8081"
        private const val STATE_TENANT_ID = 42L
        private const val OUTER_TENANT_ID = 55L
        private const val OUTER_TENANT_CODE = "outer"
        private const val MEMBERSHIP_ID = 99L
        private const val PROVIDER_ID = 7L
        private const val PROVIDER_CODE = "feishu"
        private const val AUTHORIZATION_URL = "https://upstream.example.com/authorize"
        private const val TOKEN_URL = "https://upstream.example.com/token"
    }
}
