package net.uiam.agent.outbound.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.decision.ProgrammaticDecisionService
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.outbound.domain.req.OutboundAuthorizeReq
import net.uiam.agent.outbound.domain.resp.OutboundCredentialPayload
import net.uiam.agent.outbound.repository.OutboundProviderRecord
import net.uiam.agent.outbound.repository.OutboundProviderRepository
import net.uiam.agent.outbound.repository.OutboundToolAuthzRecord
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.agent.toolprovider.ToolProviderRepository
import net.uiam.core.context.RequestContext
import java.time.Instant

/**
 * Task 11（UTIS v1 规格 §5.1.2）：`isOutboundBrokerCaller` 对 `outbound_gateway` 的
 * `tool_pep_policy.allow_outbound_token_broker` 放行及其安全边界测试。
 *
 * 覆盖：
 * - `tool_pep_policy(enabled=true, allow_outbound_token_broker=true)` 的 M2M sidecar 可领取明文第三方凭据；
 * - `allow_outbound_token_broker=false` 或 `enabled=false` 的 PEP 调用方仍受 ADR-5 明文隔离（credential==null）；
 * - 带 `act` claim 的委托态调用方不得走 M2M `tool_pep_policy` 通道领明文票；
 * - `allow_outbound_token_broker=true` 绝不授予 `/v1/broker/agents` 与 RFC 8693 Broker 资格
 *   （[ProgrammaticDecisionService.isBrokerCaller] 恒为 false）。
 */
class OutboundGatewayBrokerTest {

    private val toolAuthzRepo = mock(OutboundToolAuthzRepository::class.java)
    private val providerRepo = mock(OutboundProviderRepository::class.java)
    private val agentRepo = mock(AgentIdentityRepository::class.java)
    private val templateRepo = mock(AgentTemplateRepository::class.java)
    private val toolAuthzService = mock(ToolAuthorizationService::class.java)
    private val toolProviderRepo = mock(ToolProviderRepository::class.java)
    private val vaultService = mock(OutboundTokenVaultService::class.java)

    private lateinit var decisionService: ProgrammaticDecisionService
    private lateinit var authzService: OutboundAuthorizationService

    private val feishuProvider = OutboundProviderRecord(
        id = 7L,
        code = "feishu",
        providerType = "OAUTH2_AUTH_CODE",
        status = 1
    )

    @BeforeEach
    fun setUp() {
        decisionService = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            toolProviderRepository = toolProviderRepo
        )
        authzService = OutboundAuthorizationService(
            toolAuthzRepository = toolAuthzRepo,
            providerRepository = providerRepo,
            agentIdentityRepository = agentRepo,
            vaultService = vaultService,
            decisionService = decisionService
        )
        RequestContext.setTenant(1L, "tenant-one")

        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, "mem-uuid-1")).thenReturn(50L)
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-uuid-1")).thenReturn(1)
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 50L)).thenReturn(setOf(2L))
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, 50L)).thenReturn(setOf(3L))
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, 50L)).thenReturn(emptySet())
        `when`(agentRepo.findByUuid("agent-uuid-1")).thenReturn(
            AgentIdentityEntity(id = 10L, uuid = "agent-uuid-1", lifecycleStatus = "ACTIVE")
        )
        `when`(toolAuthzService.evaluate(1L, "send_feishu_msg", emptyList())).thenReturn(
            ToolAuthorization.Denied("TOOL_NOT_FOUND", "not found", null)
        )
        `when`(toolAuthzRepo.findMatchingRules(1L, "send_feishu_msg", 10L, 50L, setOf(2L), setOf(3L))).thenReturn(
            listOf(OutboundToolAuthzRecord(effect = "ALLOW", outboundProviderCode = "feishu"))
        )
        `when`(toolProviderRepo.findProviderCodeByToolName(1L, "send_feishu_msg")).thenReturn("saas-gw")
        `when`(toolProviderRepo.findEnabledProviderCodeByToolName(1L, "send_feishu_msg")).thenReturn("saas-gw")
        `when`(providerRepo.findByCode(1L, "feishu")).thenReturn(feishuProvider)

        val expectedPayload = OutboundCredentialPayload(accessToken = "gw-secret-tok")
        `when`(
            vaultService.acquireCredential(
                tenantId = 1L,
                provider = feishuProvider,
                membershipId = 50L,
                membershipUuid = "mem-uuid-1",
                agentId = 10L,
                agentUuid = "agent-uuid-1",
                requiredScopes = emptyList(),
                redirectUri = null,
                actClaim = null
            )
        ).thenReturn(VaultAcquireResult.Acquired(expectedPayload))
        `when`(
            vaultService.acquireCredential(
                tenantId = 1L,
                provider = feishuProvider,
                membershipId = 50L,
                membershipUuid = "mem-uuid-1",
                agentId = 10L,
                agentUuid = "agent-uuid-1",
                requiredScopes = emptyList(),
                redirectUri = null,
                actClaim = mapOf("sub" to "agent-1")
            )
        ).thenReturn(VaultAcquireResult.Acquired(expectedPayload))
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    private fun stubApplication(clientId: String, metadataJson: String) {
        `when`(agentRepo.findBrokerApplicationByClientId(clientId)).thenReturn(
            AgentIdentityRepository.BrokerApplicationRecord(
                id = 88L,
                uuid = "app-$clientId",
                clientId = clientId,
                tenantId = 1L,
                customClientMetadata = metadataJson
            )
        )
    }

    private fun buildJwt(vararg claims: Pair<String, Any>): Jwt {
        val builder = Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .subject("sidecar-caller")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
        claims.forEach { (k, v) -> builder.claim(k, v) }
        return builder.build()
    }

    private fun setCallerJwt(jwt: Jwt) {
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(jwt, emptyList())
    }

    private fun authorizeRequest() = OutboundAuthorizeReq(
        toolName = "send_feishu_msg",
        agentUuid = "agent-uuid-1",
        subjectMembershipUuid = "mem-uuid-1"
    )

    @Test
    fun `sidecar with outbound token broker flag receives plaintext credential`() {
        stubApplication(
            clientId = "gw-sidecar-client",
            metadataJson = """{"tool_pep_policy":{"enabled":true,"allowed_provider_codes":["saas-gw"],"allow_pdp_delegated_check":true,"allow_outbound_token_broker":true}}"""
        )
        setCallerJwt(buildJwt("client_id" to "gw-sidecar-client"))

        val resp = authzService.authorize(authorizeRequest())

        assertEquals("ALLOW", resp.decision)
        assertNotNull(resp.credential, "allow_outbound_token_broker=true 的 M2M sidecar 应可领取明文凭据")
        assertEquals("gw-secret-tok", resp.credential!!.accessToken)
    }

    @Test
    fun `pep caller without broker flag stays isolated`() {
        stubApplication(
            clientId = "pep-only-client",
            metadataJson = """{"tool_pep_policy":{"enabled":true,"allowed_provider_codes":["saas-gw"],"allow_pdp_delegated_check":true,"allow_outbound_token_broker":false}}"""
        )
        setCallerJwt(buildJwt("client_id" to "pep-only-client"))

        val resp = authzService.authorize(authorizeRequest())

        assertEquals("ALLOW", resp.decision)
        assertNull(resp.credential, "allow_outbound_token_broker=false 的 PEP 调用方必须遵守 ADR-5 明文隔离")
    }

    @Test
    fun `outbound flag never grants broker registration rights`() {
        stubApplication(
            clientId = "gw-sidecar-client",
            metadataJson = """{"tool_pep_policy":{"enabled":true,"allowed_provider_codes":["saas-gw"],"allow_pdp_delegated_check":true,"allow_outbound_token_broker":true}}"""
        )
        val jwt = buildJwt("client_id" to "gw-sidecar-client")

        assertFalse(
            decisionService.isBrokerCaller(jwt),
            "tool_pep_policy.allow_outbound_token_broker 绝不得赋予平台 Broker 登记或 RFC 8693 换票资格"
        )
    }

    @Test
    fun `disabled tool pep policy with broker flag stays isolated`() {
        stubApplication(
            clientId = "disabled-gw-client",
            metadataJson = """{"tool_pep_policy":{"enabled":false,"allow_outbound_token_broker":true}}"""
        )
        setCallerJwt(buildJwt("client_id" to "disabled-gw-client"))

        val resp = authzService.authorize(authorizeRequest())

        assertEquals("ALLOW", resp.decision)
        assertNull(resp.credential, "tool_pep_policy.enabled=false 必须 fail-closed 不返明文凭据")
    }

    @Test
    fun `delegated jwt with act claim cannot use tool pep outbound broker flag`() {
        stubApplication(
            clientId = "gw-sidecar-client",
            metadataJson = """{"tool_pep_policy":{"enabled":true,"allowed_provider_codes":["saas-gw"],"allow_pdp_delegated_check":true,"allow_outbound_token_broker":true}}"""
        )
        setCallerJwt(buildJwt("client_id" to "gw-sidecar-client", "act" to mapOf("sub" to "agent-1")))

        val resp = authzService.authorize(authorizeRequest())

        assertEquals("ALLOW", resp.decision)
        assertNull(resp.credential, "非 M2M（含 act claim）调用方不得经 tool_pep_policy 领取明文凭据")
    }

    @Test
    fun `azp fallback resolves tool pep outbound broker flag`() {
        stubApplication(
            clientId = "gw-azp-client",
            metadataJson = """{"tool_pep_policy":{"enabled":true,"allowed_provider_codes":["saas-gw"],"allow_pdp_delegated_check":true,"allow_outbound_token_broker":true}}"""
        )
        setCallerJwt(buildJwt("azp" to "gw-azp-client"))

        val resp = authzService.authorize(authorizeRequest())

        assertEquals("ALLOW", resp.decision)
        assertEquals("gw-secret-tok", resp.credential?.accessToken)
    }
}
