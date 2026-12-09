package net.uiam.agent.outbound

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.outbound.client.DefaultOutboundOAuthHttpClient
import net.uiam.agent.outbound.domain.req.OutboundAuthorizeReq
import net.uiam.agent.outbound.domain.resp.OutboundCredentialPayload
import net.uiam.agent.outbound.repository.OutboundProviderRecord
import net.uiam.agent.outbound.repository.OutboundProviderRepository
import net.uiam.agent.outbound.repository.OutboundToolAuthzRecord
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.outbound.service.OutboundAuthorizationService
import net.uiam.agent.outbound.service.OutboundOAuthStatePayload
import net.uiam.agent.outbound.service.OutboundOAuthStateStore
import net.uiam.agent.outbound.service.OutboundTokenVaultService
import net.uiam.agent.decision.ProgrammaticDecisionService
import net.uiam.agent.outbound.service.VaultAcquireResult
import net.uiam.agent.repository.AgentIdentityRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.core.context.RequestContext
import java.time.Instant

class OutboundVaultAndAuthzTest {

    private val toolAuthzRepo = Mockito.mock(OutboundToolAuthzRepository::class.java)
    private val providerRepo = Mockito.mock(OutboundProviderRepository::class.java)
    private val agentRepo = Mockito.mock(AgentIdentityRepository::class.java)
    private val templateRepo = Mockito.mock(AgentTemplateRepository::class.java)
    private val toolAuthzService = Mockito.mock(ToolAuthorizationService::class.java)
    private val vaultService = Mockito.mock(OutboundTokenVaultService::class.java)

    private val authzService = OutboundAuthorizationService(
        toolAuthzRepository = toolAuthzRepo,
        providerRepository = providerRepo,
        agentIdentityRepository = agentRepo,
        vaultService = vaultService,
        decisionService = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo
        )
    )

    @BeforeEach
    fun setUp() {
        RequestContext.setTenant(1L, "tenant-one")
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    @Test
    fun `SSRF validator blocks loopback, private IP, link-local, and insecure http`() {
        val client = DefaultOutboundOAuthHttpClient(allowInsecureHttp = false)
        assertThrows(ProblemException::class.java) { client.validateUrlForSsrf("http://example.com/token") }
        assertThrows(ProblemException::class.java) { client.validateUrlForSsrf("https://127.0.0.1/token") }
        assertThrows(ProblemException::class.java) { client.validateUrlForSsrf("https://169.254.169.254/latest") }
        assertThrows(ProblemException::class.java) { client.validateUrlForSsrf("https://10.0.0.1/token") }
        assertThrows(ProblemException::class.java) { client.validateUrlForSsrf("https://localhost/token") }
        client.validateUrlForSsrf("https://open.feishu.cn/open-apis/authen/v1/oauth/token")
    }

    @Test
    fun `OAuth state store is single-use atomic consume`() {
        val store = OutboundOAuthStateStore(null)
        store.save("state-1", OutboundOAuthStatePayload(tenantId = 1L, membershipId = 99L, providerId = 5L, providerCode = "feishu"))
        val first = store.consume("state-1")
        assertNotNull(first)
        assertEquals(99L, first?.membershipId)
        assertNull(store.consume("state-1"))
    }

    @Test
    fun `explicit DENY overrides ALLOW and Broker isolation hides plaintext token from non-broker`() {
        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, "mem-uuid-1")).thenReturn(50L)
        // Task 9 实时吊销门禁：新增状态直查桩（在册启用）
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-uuid-1")).thenReturn(1)
        `when`(agentRepo.findByUuid("agent-uuid-1")).thenReturn(
            AgentIdentityEntity(id = 10L, uuid = "agent-uuid-1", lifecycleStatus = "ACTIVE")
        )
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 50L)).thenReturn(setOf(2L))
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, 50L)).thenReturn(setOf(3L))
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, 50L)).thenReturn(emptySet())
        `when`(toolAuthzService.evaluate(1L, "restart_service", emptyList())).thenReturn(
            ToolAuthorization.Denied("TOOL_NOT_FOUND", "not found", null)
        )

        // 1. 显式 DENY 压倒 ALLOW
        `when`(toolAuthzRepo.findMatchingRules(1L, "restart_service", 10L, 50L, setOf(2L), setOf(3L))).thenReturn(
            listOf(
                OutboundToolAuthzRecord(effect = "ALLOW", outboundProviderCode = "feishu"),
                OutboundToolAuthzRecord(effect = "DENY")
            )
        )
        val denyResp = authzService.authorize(
            OutboundAuthorizeReq(toolName = "restart_service", agentUuid = "agent-uuid-1", subjectMembershipUuid = "mem-uuid-1")
        )
        assertEquals("DENY", denyResp.decision)
        assertEquals("TOOL_POLICY_DENIED", denyResp.reason)

        // 2. 仅 ALLOW + 非 Broker 调用方（无 PERM_tenant:agent:outbound:broker）：放行但不返回明文 access_token
        `when`(toolAuthzRepo.findMatchingRules(1L, "restart_service", 10L, 50L, setOf(2L), setOf(3L))).thenReturn(
            listOf(OutboundToolAuthzRecord(effect = "ALLOW", outboundProviderCode = "feishu"))
        )
        `when`(providerRepo.findByCode(1L, "feishu")).thenReturn(
            OutboundProviderRecord(id = 7L, code = "feishu", providerType = "OAUTH2_AUTH_CODE", status = 1)
        )
        val expectedPayload = OutboundCredentialPayload(accessToken = "secret-tok")
        `when`(
            vaultService.acquireCredential(
                tenantId = 1L,
                provider = OutboundProviderRecord(id = 7L, code = "feishu", providerType = "OAUTH2_AUTH_CODE", status = 1),
                membershipId = 50L,
                membershipUuid = "mem-uuid-1",
                agentId = 10L,
                agentUuid = "agent-uuid-1",
                requiredScopes = emptyList(),
                redirectUri = null,
                actClaim = mapOf("sub" to "agent-1")
            )
        ).thenReturn(VaultAcquireResult.Acquired(expectedPayload))
        `when`(
            vaultService.acquireCredential(
                tenantId = 1L,
                provider = OutboundProviderRecord(id = 7L, code = "feishu", providerType = "OAUTH2_AUTH_CODE", status = 1),
                membershipId = 50L,
                membershipUuid = "mem-uuid-1",
                agentId = 10L,
                agentUuid = "agent-uuid-1",
                requiredScopes = emptyList(),
                redirectUri = null,
                actClaim = null
            )
        ).thenReturn(VaultAcquireResult.Acquired(expectedPayload))

        val nonBrokerJwt = Jwt.withTokenValue("t").header("alg", "RS256").subject("agent-1")
            .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60))
            .claim("act", mapOf("sub" to "agent-1")).build()
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(nonBrokerJwt, emptyList())

        val nonBrokerResp = authzService.authorize(
            OutboundAuthorizeReq(toolName = "restart_service", agentUuid = "agent-uuid-1", subjectMembershipUuid = "mem-uuid-1")
        )
        assertEquals("ALLOW", nonBrokerResp.decision)
        assertNull(nonBrokerResp.credential, "非 Broker 不得领取明文第三方 token")

        // 3. Broker 调用方：放行且返回明文 access_token
        val brokerJwt = Jwt.withTokenValue("t2").header("alg", "RS256").subject("lexcorp-saas")
            .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build()
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(
            brokerJwt,
            listOf(SimpleGrantedAuthority("PERM_tenant:agent:outbound:broker"))
        )
        val brokerResp = authzService.authorize(
            OutboundAuthorizeReq(toolName = "restart_service", agentUuid = "agent-uuid-1", subjectMembershipUuid = "mem-uuid-1")
        )
        assertEquals("ALLOW", brokerResp.decision)
        assertTrue(brokerResp.credential?.accessToken == "secret-tok")
    }
}
