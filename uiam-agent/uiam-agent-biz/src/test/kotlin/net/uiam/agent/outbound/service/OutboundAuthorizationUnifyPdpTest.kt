package net.uiam.agent.outbound.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.approval.repository.AgentActionApprovalRecord
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.agent.decision.ProgrammaticDecisionContext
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
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.service.IAuditLogService
import net.uiam.authz.domain.enums.RemediationTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.service.IPolicyDecisionService
import net.uiam.core.context.RequestContext

/**
 * [OutboundAuthorizationService] 第 1 层裁决委托统一 PDP 内核后的对外契约
 * （lexcorp 现有依赖的响应形状不得变化）。
 */
class OutboundAuthorizationUnifyPdpTest {

    private val toolAuthzRepo = mock(OutboundToolAuthzRepository::class.java)
    private val providerRepo = mock(OutboundProviderRepository::class.java)
    private val agentRepo = mock(AgentIdentityRepository::class.java)
    private val templateRepo = mock(AgentTemplateRepository::class.java)
    private val toolAuthzService = mock(ToolAuthorizationService::class.java)
    private val vaultService = mock(OutboundTokenVaultService::class.java)
    private val approvalService = mock(AgentActionApprovalService::class.java)
    private val pdp = mock(IPolicyDecisionService::class.java)
    private val auditLogService = mock(IAuditLogService::class.java)

    @Suppress("UNCHECKED_CAST")
    private val approvalProvider = mock(ObjectProvider::class.java) as ObjectProvider<AgentActionApprovalService>

    @Suppress("UNCHECKED_CAST")
    private val pdpProvider = mock(ObjectProvider::class.java) as ObjectProvider<IPolicyDecisionService>

    @Suppress("UNCHECKED_CAST")
    private val auditProvider = mock(ObjectProvider::class.java) as ObjectProvider<IAuditLogService>

    private val feishu = OutboundProviderRecord(id = 7L, code = "feishu", providerType = "OAUTH2_AUTH_CODE", status = 1)

    private fun <T> anyNonNull(fallback: T): T {
        Mockito.any<T>()
        return fallback
    }

    private fun newService(withPdp: Boolean = false, withAudit: Boolean = false) = OutboundAuthorizationService(
        toolAuthzRepository = toolAuthzRepo,
        providerRepository = providerRepo,
        agentIdentityRepository = agentRepo,
        vaultService = vaultService,
        decisionService = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            policyDecisionServiceProvider = if (withPdp) pdpProvider else null,
            approvalServiceProvider = approvalProvider
        ),
        auditLogServiceProvider = if (withAudit) auditProvider else null
    )

    @BeforeEach
    fun setUp() {
        RequestContext.setTenant(1L, "tenant-one")
        `when`(providerRepo.findByCode(1L, "feishu")).thenReturn(feishu)
        `when`(approvalProvider.ifAvailable).thenReturn(approvalService)
        `when`(pdpProvider.ifAvailable).thenReturn(pdp)
        `when`(auditProvider.ifAvailable).thenReturn(auditLogService)
        `when`(agentRepo.findByUuid("ag-1")).thenReturn(
            AgentIdentityEntity(id = 10L, uuid = "ag-1", tenantId = 1L, membershipId = 500L, lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE)
        )
        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, "mem-1")).thenReturn(50L)
        // Task 9 实时吊销门禁：新增状态直查桩（在册启用）
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-1")).thenReturn(1)
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, 50L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 50L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, 50L)).thenReturn(emptySet())
        `when`(toolAuthzService.evaluate(Mockito.eq(1L), Mockito.anyString(), Mockito.anyCollection()))
            .thenReturn(ToolAuthorization.Denied(ToolAuthorizationService.REASON_TOOL_NOT_FOUND, "not found", null))
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    private fun setCallerJwt(vararg claims: Pair<String, Any>) {
        val builder = Jwt.withTokenValue("tok").header("alg", "RS256").subject("caller")
        claims.forEach { (k, v) -> builder.claim(k, v) }
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(builder.build())
    }

    private fun setBrokerJwt() {
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(
            Jwt.withTokenValue("tok").header("alg", "RS256").subject("broker").build(),
            listOf(SimpleGrantedAuthority("PERM_tenant:agent:outbound:broker"))
        )
    }

    private fun stubAllowRule(toolName: String, membershipId: Long = 50L, providerCode: String? = "feishu") {
        `when`(
            toolAuthzRepo.findMatchingRules(1L, toolName, 10L, membershipId, emptySet(), emptySet())
        ).thenReturn(listOf(OutboundToolAuthzRecord(effect = "ALLOW", outboundProviderCode = providerCode)))
    }

    private fun stubAcquire(): VaultAcquireResult.Acquired {
        val acquired = VaultAcquireResult.Acquired(OutboundCredentialPayload(accessToken = "secret-tok"))
        `when`(
            vaultService.acquireCredential(
                tenantId = 1L, provider = feishu, membershipId = 50L, membershipUuid = "mem-1",
                agentId = 10L, agentUuid = "ag-1", requiredScopes = emptyList(), redirectUri = null, actClaim = null
            )
        ).thenReturn(acquired)
        return acquired
    }

    private fun req(toolName: String = "t", providerCode: String? = "feishu") = OutboundAuthorizeReq(
        toolName = toolName, providerCode = providerCode, agentUuid = "ag-1", subjectMembershipUuid = "mem-1"
    )

    @Test
    fun `unregistered tool name without explicit ALLOW rule stays DENY`() {
        `when`(toolAuthzRepo.findMatchingRules(1L, "github_pr", 10L, 50L, emptySet(), emptySet())).thenReturn(emptyList())
        // 未注册工具：RBAC 求值结果为 TOOL_NOT_FOUND
        `when`(toolAuthzService.evaluate(1L, "github_pr", emptyList()))
            .thenReturn(ToolAuthorization.Denied(ToolAuthorizationService.REASON_TOOL_NOT_FOUND, "not found", null))

        val resp = newService().authorize(req(toolName = "github_pr"))

        assertEquals("DENY", resp.decision)
        assertEquals("TOOL_AUTHZ_NOT_GRANTED", resp.reason)
        assertEquals("github_pr", resp.toolName)
        verifyNoInteractions(vaultService)
    }

    @Test
    fun `ALLOW maps credential for broker caller`() {
        stubAllowRule("t")
        stubAcquire()
        setBrokerJwt()

        val resp = newService().authorize(req())

        assertEquals("ALLOW", resp.decision)
        assertEquals("feishu", resp.providerCode)
        assertEquals("secret-tok", resp.credential?.accessToken)
        assertNull(resp.remediation)
    }

    @Test
    fun `ALLOW hides plaintext credential from non-broker caller`() {
        stubAllowRule("t")
        stubAcquire()
        val actClaim = mapOf<String, Any>("sub" to "ag-1")
        `when`(
            vaultService.acquireCredential(
                tenantId = 1L, provider = feishu, membershipId = 50L, membershipUuid = "mem-1",
                agentId = 10L, agentUuid = "ag-1", requiredScopes = emptyList(), redirectUri = null, actClaim = actClaim
            )
        ).thenReturn(VaultAcquireResult.Acquired(OutboundCredentialPayload(accessToken = "secret-tok")))
        setCallerJwt("act" to actClaim, "membership_id" to 50L)

        val resp = newService().authorize(req())

        assertEquals("ALLOW", resp.decision)
        assertNull(resp.credential, "非 Broker 不得领取明文第三方 token")
    }

    @Test
    fun `APPROVAL_REQUIRED keeps obligations approval fields and fills remediation provider`() {
        stubAllowRule("t")
        `when`(pdp.decide(anyNonNull(AuthorizationRequest(1L, null, SubjectDescriptor(0L), "", ResourceDescriptor("mcp_tool")))))
            .thenReturn(
                AuthorizationDecision(
                    value = AuthorizationDecision.DecisionValue.PERMIT,
                    remediation = RemediationTypeEnum.APPROVAL_REQUIRED,
                    reasonCode = "POLICY_WRITE_APPROVAL"
                )
            )
        `when`(
            approvalService.createOrReusePending(
                1L, 10L, "ag-1", 50L, "ag-1", 50L, "mem-1", null, "t", "feishu", null,
                "POLICY_WRITE_APPROVAL", null, null, "ON_BEHALF_OF_USER"
            )
        ).thenReturn(
            AgentActionApprovalRecord(
                id = 430L, uuid = "apr-1", tenantId = 1L,
                requesterMembershipId = 50L, requesterMembershipUuid = "ag-1",
                onBehalfOfMembershipId = 50L, onBehalfOfMembershipUuid = "mem-1",
                toolName = "t", actionArgsHash = "hash-1", status = "PENDING", approverRouting = "ON_BEHALF_OF_USER"
            )
        )

        val resp = newService(withPdp = true).authorize(req())

        assertEquals("APPROVAL_REQUIRED", resp.decision)
        assertEquals("POLICY_WRITE_APPROVAL", resp.reason)
        assertEquals("apr-1", resp.obligations?.get("approval_id"))
        assertEquals("/approvals/apr-1", resp.obligations?.get("approval_url"))
        assertEquals("feishu", resp.remediation?.providerCode)
        assertEquals("apr-1", resp.remediation?.approvalId)
        verifyNoInteractions(vaultService)
    }

    @Test
    fun `CONSENT_REQUIRED passes consent payload through untouched`() {
        stubAllowRule("t")
        `when`(
            vaultService.acquireCredential(
                tenantId = 1L, provider = feishu, membershipId = 50L, membershipUuid = "mem-1",
                agentId = 10L, agentUuid = "ag-1", requiredScopes = emptyList(), redirectUri = null, actClaim = null
            )
        ).thenReturn(
            VaultAcquireResult.ConsentRequired(
                authorizeUrl = "https://example.com/oauth", providerCode = "feishu",
                requiredScopes = emptyList(), expiresIn = 600L
            )
        )

        val resp = newService().authorize(req())

        assertEquals("CONSENT_REQUIRED", resp.decision)
        assertEquals("https://example.com/oauth", resp.consent?.authorizeUrl)
        assertEquals("feishu", resp.providerCode)
    }

    @Test
    fun `risk level and context from request reach the decision`() {
        stubAllowRule("t")
        `when`(pdp.decide(anyNonNull(AuthorizationRequest(1L, null, SubjectDescriptor(0L), "", ResourceDescriptor("mcp_tool")))))
            .thenReturn(AuthorizationDecision(value = AuthorizationDecision.DecisionValue.PERMIT, remediation = RemediationTypeEnum.ALLOW))

        newService(withPdp = true).authorize(
            OutboundAuthorizeReq(
                toolName = "t", providerCode = "feishu", agentUuid = "ag-1", subjectMembershipUuid = "mem-1",
                bizRef = "run-9",
                toolRiskLevel = "write",
                toolCategory = "ext_mcp",
                context = ProgrammaticDecisionContext(entryChannel = "api_s2s")
            )
        )

        val captor = ArgumentCaptor.forClass(AuthorizationRequest::class.java)
        verify(pdp).decide(captor.captureNonNull(AuthorizationRequest(1L, null, SubjectDescriptor(0L), "", ResourceDescriptor("mcp_tool"))))
        assertEquals("write", captor.value.agent?.get("risk_level"))
        assertEquals("ext_mcp", captor.value.agent?.get("tool_category"))
        assertEquals("api_s2s", captor.value.environment["entry_channel"])
        assertEquals("run-9", captor.value.environment["biz_ref"])
        assertEquals("mcp_tool", captor.value.resource.type)
    }

    @Test
    fun `machine token without body subject still resolves its own membership`() {
        setCallerJwt("membership_id" to 99L)
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 99L)).thenReturn(setOf(2L))
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, 99L)).thenReturn(setOf(3L))
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, 99L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findMatchingRules(1L, "t", 10L, 99L, setOf(2L), setOf(3L)))
            .thenReturn(listOf(OutboundToolAuthzRecord(effect = "DENY")))

        val resp = newService().authorize(OutboundAuthorizeReq(toolName = "t", providerCode = "feishu", agentUuid = "ag-1"))

        assertEquals("DENY", resp.decision)
        assertEquals("TOOL_POLICY_DENIED", resp.reason)
        verifyNoInteractions(vaultService)
    }

    @Test
    fun `one authorize writes exactly one audit record`() {
        stubAllowRule("t")
        stubAcquire()
        setBrokerJwt()

        newService(withAudit = true).authorize(req())

        verify(auditLogService).saveAsync(org.mockito.ArgumentMatchers.any(AuditLogEntity::class.java) ?: AuditLogEntity())
    }

    private fun <T> ArgumentCaptor<T>.captureNonNull(fallback: T): T {
        capture()
        return fallback
    }
}
