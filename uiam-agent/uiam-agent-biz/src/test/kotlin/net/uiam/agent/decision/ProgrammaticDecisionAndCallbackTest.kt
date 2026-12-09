package net.uiam.agent.decision

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.approval.repository.AgentActionApprovalRecord
import net.uiam.agent.approval.repository.AgentActionApprovalRepository
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.agent.approval.service.MandateExchangeCodeStore
import net.uiam.agent.approval.service.MandateVerifyResult
import net.uiam.agent.broker.BrokerAgentService
import net.uiam.agent.broker.BrokerMandateController
import net.uiam.agent.broker.BrokerMandateExchangeReq
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.authn.domain.model.AgentBrokerPolicy
import net.uiam.authz.domain.enums.RemediationTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.service.IPolicyDecisionService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.impl.WebhookServiceImpl
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset

class ProgrammaticDecisionAndCallbackTest {

    private val agentRepo = mock(AgentIdentityRepository::class.java)
    private val templateRepo = mock(AgentTemplateRepository::class.java)
    private val toolAuthzService = mock(ToolAuthorizationService::class.java)
    private val toolAuthzRepo = mock(OutboundToolAuthzRepository::class.java)
    private val approvalService = mock(AgentActionApprovalService::class.java)
    private val deptLeaderResolver = mock(DeptLeaderResolver::class.java)

    @Suppress("UNCHECKED_CAST")
    private val approvalProvider = mock(ObjectProvider::class.java) as ObjectProvider<AgentActionApprovalService>

    @Suppress("UNCHECKED_CAST")
    private val deptLeaderProvider = mock(ObjectProvider::class.java) as ObjectProvider<DeptLeaderResolver>

    @Suppress("UNCHECKED_CAST")
    private val membershipProvider = mock(ObjectProvider::class.java) as ObjectProvider<MembershipRepository>
    private val membershipRepository = mock(MembershipRepository::class.java)

    private lateinit var service: ProgrammaticDecisionService

    private fun <T> anyNonNull(fallback: T): T {
        Mockito.any<T>()
        return fallback
    }

    private fun <T> eqNonNull(value: T): T {
        Mockito.eq(value)
        return value
    }

    private fun <T> captureNonNull(captor: ArgumentCaptor<T>, fallback: T): T {
        captor.capture()
        return fallback
    }

    @BeforeEach
    fun setUp() {
        `when`(approvalProvider.ifAvailable).thenReturn(approvalService)
        service = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            policyDecisionServiceProvider = null,
            approvalServiceProvider = approvalProvider
        )
        RequestContext.setTenantId(1L)
        RequestContext.setTenantCode("acme")
        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, "mem-alice")).thenReturn(101L)
        // Task 9 实时吊销门禁：新增状态直查桩（在册启用）
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-alice")).thenReturn(1)
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, 101L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 101L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, 101L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findMatchingRules(1L, "dynamic_erp_refund", 10L, 101L, emptySet(), emptySet())).thenReturn(emptyList())
        `when`(toolAuthzRepo.findMatchingRules(1L, "dynamic_kb_query", 10L, 101L, emptySet(), emptySet())).thenReturn(emptyList())
        `when`(toolAuthzService.evaluate(Mockito.eq(1L), Mockito.anyString(), Mockito.anyCollection()))
            .thenReturn(ToolAuthorization.Denied(ToolAuthorizationService.REASON_TOOL_NOT_FOUND, "not found", null))
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    private fun stubAgent(autonomy: String, boundaryJson: String? = null) {
        `when`(agentRepo.findByUuid("ag-1")).thenReturn(
            AgentIdentityEntity(
                id = 10L,
                uuid = "ag-1",
                tenantId = 1L,
                spaceId = 20L,
                hostingMode = AgentIdentityEntity.HOSTING_PLATFORM_HOSTED,
                membershipId = 500L,
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE,
                autonomyLevel = autonomy,
                boundaryOverride = boundaryJson
            )
        )
        `when`(agentRepo.resolveAgentMembershipId(anyNonNull(AgentIdentityEntity()))).thenReturn(500L)
    }

    private fun stubAgentWithOwner(autonomy: String, ownerUserId: Long) {
        `when`(agentRepo.findByUuid("ag-1")).thenReturn(
            AgentIdentityEntity(
                id = 10L,
                uuid = "ag-1",
                tenantId = 1L,
                spaceId = 20L,
                hostingMode = AgentIdentityEntity.HOSTING_PLATFORM_HOSTED,
                membershipId = 500L,
                ownerUserId = ownerUserId,
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE,
                autonomyLevel = autonomy
            )
        )
        `when`(agentRepo.resolveAgentMembershipId(anyNonNull(AgentIdentityEntity()))).thenReturn(500L)
    }

    /** 无 agent 的人类调用方 JWT（claims 由用例注入）。 */
    private fun setCallerJwt(vararg claims: Pair<String, Any>) {
        val builder = Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .subject("caller")
        claims.forEach { (k, v) -> builder.claim(k, v) }
        SecurityContextHolder.getContext().authentication =
            JwtAuthenticationToken(builder.issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).build())
    }

    private fun stubSubjectAccess(membershipId: Long, agentId: Long?, toolName: String) {
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(
            toolAuthzRepo.findMatchingRules(1L, toolName, agentId, membershipId, emptySet(), emptySet())
        ).thenReturn(emptyList())
    }

    @Test
    fun `dynamic unregistered tool allows read under POLICY_FALLBACK and denies write for L0_READONLY`() {
        stubAgent("L0_READONLY")

        val readResp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_kb_query", category = "connector", riskLevel = "read")
            )
        )
        assertTrue(readResp.allowed)
        assertEquals("ALLOW", readResp.decision)

        val writeResp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write")
            )
        )
        assertFalse(writeResp.allowed)
        assertEquals("DENY", writeResp.decision)
        assertEquals("AUTONOMY_L0_READONLY_VIOLATION", writeResp.reasonCode)
    }

    @Test
    fun `external MCP channel caps L2_BOUNDED down to L1_SUPERVISED and requires approval on write`() {
        stubAgent("L2_BOUNDED")
        `when`(
            approvalService.createOrReusePending(
                tenantId = 1L,
                agentId = 10L,
                agentUuid = "ag-1",
                requesterMembershipId = 500L,
                requesterMembershipUuid = "ag-1",
                onBehalfOfMembershipId = 101L,
                onBehalfOfMembershipUuid = "mem-alice",
                expectedApproverMembershipId = null,
                toolName = "dynamic_erp_refund",
                providerCode = null,
                actionArgs = mapOf("amount" to 200),
                reason = "EXTERNAL_CHANNEL_AUTONOMY_CAPPED_APPROVAL_REQUIRED",
                bizRef = "run-99",
                callId = "call-7",
                approverRouting = "ON_BEHALF_OF_USER"
            )
        ).thenReturn(
            AgentActionApprovalRecord(
                id = 420L,
                uuid = "appr-uuid-1",
                tenantId = 1L,
                agentId = 10L,
                agentUuid = "ag-1",
                requesterMembershipId = 500L,
                requesterMembershipUuid = "ag-1",
                onBehalfOfMembershipId = 101L,
                onBehalfOfMembershipUuid = "mem-alice",
                toolName = "dynamic_erp_refund",
                actionArgsHash = "hash-200",
                status = "PENDING",
                approverRouting = "ON_BEHALF_OF_USER"
            )
        )

        val resp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write"),
                actionArgs = mapOf("amount" to 200),
                context = ProgrammaticDecisionContext(
                    bizRef = "run-99",
                    callId = "call-7",
                    entryChannel = "mcp_external",
                    callerClientId = "codex-cli",
                    clientTrustLevel = "UNTRUSTED_DCR",
                    interactionMode = "interactive"
                )
            )
        )

        assertFalse(resp.allowed)
        assertEquals("APPROVAL_REQUIRED", resp.decision)
        assertEquals("L1_SUPERVISED", resp.effectiveAutonomyLevel)
        assertEquals("appr-uuid-1", resp.remediation?.approvalId)
        assertEquals("hash-200", resp.remediation?.argsSha256)
    }

    @Test
    fun `non_interactive mode fails closed without creating dangling pending approval`() {
        stubAgent("L1_SUPERVISED")
        `when`(approvalService.canonicalSha256(mapOf("amount" to 500))).thenReturn("hash-500")

        val resp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write"),
                actionArgs = mapOf("amount" to 500),
                context = ProgrammaticDecisionContext(interactionMode = "non_interactive")
            )
        )

        assertFalse(resp.allowed)
        assertEquals("APPROVAL_REQUIRED", resp.decision)
        assertEquals("NON_INTERACTIVE_APPROVAL_REQUIRED", resp.reasonCode)
        assertNull(resp.remediation?.approvalId)
        verify(approvalService).canonicalSha256(mapOf("amount" to 500))
        Mockito.verifyNoMoreInteractions(approvalService)
    }

    @Test
    fun `DENY_BY_DEFAULT broker policy rejects unregistered dynamic tool`() {
        stubAgent("L2_BOUNDED")
        val jwt = Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .subject("strict-broker")
            .claim("client_id", "strict-broker")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build()
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(jwt)
        `when`(agentRepo.findBrokerApplicationByClientId("strict-broker")).thenReturn(
            AgentIdentityRepository.BrokerApplicationRecord(
                id = 80L,
                uuid = "app-80",
                clientId = "strict-broker",
                tenantId = 1L,
                customClientMetadata = """{"agent_broker_policy":{"enabled":true,"unknown_tool_mode":"DENY_BY_DEFAULT"}}"""
            )
        )

        val resp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_kb_query", category = "connector", riskLevel = "read")
            )
        )

        assertFalse(resp.allowed)
        assertEquals("DENY", resp.decision)
        assertEquals("TOOL_NOT_REGISTERED", resp.reasonCode)
    }

    @Test
    fun `isBrokerCaller is true only for a registered broker application client`() {
        `when`(agentRepo.findBrokerApplicationByClientId("trusted-broker")).thenReturn(
            AgentIdentityRepository.BrokerApplicationRecord(
                id = 81L,
                uuid = "app-81",
                clientId = "trusted-broker",
                tenantId = 1L,
                customClientMetadata = """{"agent_broker_policy":{"enabled":true}}"""
            )
        )

        val brokerToken = Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .subject("broker-sub")
            .claim("client_id", "trusted-broker")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build()
        assertTrue(service.isBrokerCaller(brokerToken))

        val unknownToken = Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .subject("plain-sub")
            .claim("client_id", "unknown-app")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build()
        assertFalse(service.isBrokerCaller(unknownToken))

        // azp 回落与无 client_id 的 fail-closed
        val azpToken = Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .subject("azp-sub")
            .claim("azp", "trusted-broker")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build()
        assertTrue(service.isBrokerCaller(azpToken))
        val anonymousToken = Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .subject("no-client")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build()
        assertFalse(service.isBrokerCaller(anonymousToken))
        assertFalse(service.isBrokerCaller(null))
    }

    @Test
    fun `approval decided webhook issues single-use mandate_exchange_code without leaking raw mandate_token`() {
        val approvalRepo = mock(AgentActionApprovalRepository::class.java)
        val webhookService = mock(WebhookServiceImpl::class.java)
        val codeStore = MandateExchangeCodeStore(null)

        @Suppress("UNCHECKED_CAST")
        val webhookProvider = mock(ObjectProvider::class.java) as ObjectProvider<WebhookServiceImpl>
        @Suppress("UNCHECKED_CAST")
        val codeStoreProvider = mock(ObjectProvider::class.java) as ObjectProvider<MandateExchangeCodeStore>
        `when`(webhookProvider.ifAvailable).thenReturn(webhookService)
        `when`(codeStoreProvider.ifAvailable).thenReturn(codeStore)

        val realApprovalSvc = AgentActionApprovalService(approvalRepo, webhookProvider, codeStoreProvider)
        codeStore.saveCorrelation(1L, "appr-99", "run-abc", "call-xyz")

        val pendingRow = AgentActionApprovalRecord(
            id = 55L,
            uuid = "appr-99",
            tenantId = 1L,
            agentId = 10L,
            agentUuid = "ag-1",
            requesterMembershipId = 500L,
            requesterMembershipUuid = "ag-1",
            onBehalfOfMembershipId = 101L,
            onBehalfOfMembershipUuid = "mem-alice",
            toolName = "dynamic_erp_refund",
            actionArgsHash = "hash-123",
            status = "PENDING",
            expiresAt = OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(10)
        )
        val approvedRow = pendingRow.copy(status = "APPROVED", approverMembershipUuid = "mem-alice")
        `when`(approvalRepo.findByUuid(1L, "appr-99")).thenReturn(pendingRow, approvedRow)
        `when`(
            approvalRepo.approve(
                Mockito.eq(1L), Mockito.eq(55L), Mockito.eq(101L), eqNonNull("mem-alice"),
                Mockito.any(), anyNonNull(""),
                anyNonNull(java.time.LocalDateTime.now()),
                anyNonNull(java.time.LocalDateTime.now())
            )
        ).thenReturn(true)

        val approved = realApprovalSvc.approve(
            tenantId = 1L,
            approverMembershipId = 101L,
            approverMembershipUuid = "mem-alice",
            approvalUuid = "appr-99",
            decisionNote = "ok",
            enforceApproverMatch = true
        )

        @Suppress("UNCHECKED_CAST")
        val payloadCaptor = ArgumentCaptor.forClass(Map::class.java) as ArgumentCaptor<Map<String, Any?>>
        verify(webhookService).publishEvent(
            eqNonNull("agent.approval.decided"),
            Mockito.eq(1L),
            Mockito.eq(0L),
            captureNonNull(payloadCaptor, emptyMap())
        )
        val payload = payloadCaptor.value
        assertEquals("APPROVED", payload["status"])
        assertEquals("run-abc", payload["biz_ref"])
        assertEquals("call-xyz", payload["call_id"])
        assertNull(payload["mandate_token"], "Webhook 载荷绝不得明文传 mandate_token")
        val exchangeCode = payload["mandate_exchange_code"]?.toString()
        assertNotNull(exchangeCode)
        assertTrue(exchangeCode!!.startsWith("mxc_"))

        // 受信任 Broker 凭一次性换取码原子领取 mandate_token（二次消费必拒）
        val brokerSvc = mock(BrokerAgentService::class.java)
        `when`(brokerSvc.requireVerifiedBroker()).thenReturn(
            BrokerAgentService.VerifiedBroker(
                AgentIdentityRepository.BrokerApplicationRecord(50L, "app-50", "lexcorp-saas", 1L, null),
                AgentBrokerPolicy(enabled = true)
            )
        )
        val mandateController = BrokerMandateController(brokerSvc, codeStore)
        val exchanged = mandateController.exchange(BrokerMandateExchangeReq(code = exchangeCode))
        assertEquals("appr-99", exchanged.approvalId)
        assertEquals(approved.mandateToken, exchanged.mandateToken)
        assertEquals("dynamic_erp_refund", exchanged.toolName)

        // 单次原子消费：重放必抛异常
        assertThrows(ProblemException::class.java) {
            mandateController.exchange(BrokerMandateExchangeReq(code = exchangeCode))
        }
    }

    @Test
    fun `valid mandate allows execution while tampered args denies with MANDATE_ARGS_MISMATCH`() {
        stubAgent("L1_SUPERVISED")
        `when`(approvalService.verifyAndConsumeMandate(1L, "mnd_ok", "dynamic_erp_refund", mapOf("amount" to 100)))
            .thenReturn(MandateVerifyResult.VALID_CONSUMED)
        `when`(approvalService.verifyAndConsumeMandate(1L, "mnd_ok", "dynamic_erp_refund", mapOf("amount" to 999999)))
            .thenReturn(MandateVerifyResult.ARGS_MISMATCH)

        val okResp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write"),
                actionArgs = mapOf("amount" to 100),
                mandateToken = "mnd_ok"
            )
        )
        assertTrue(okResp.allowed)
        assertEquals("ALLOW", okResp.decision)

        val tamperedResp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write"),
                actionArgs = mapOf("amount" to 999999),
                mandateToken = "mnd_ok"
            )
        )
        assertFalse(tamperedResp.allowed)
        assertEquals("DENY", tamperedResp.decision)
        assertEquals("MANDATE_ARGS_MISMATCH", tamperedResp.reasonCode)
    }

    // ------------------------------------------------------------------
    // Task 9: human-only PDP path（无 agent 时跳过 AGENT_LIFECYCLE / TEMPLATE_BOUNDARY
    // 与自主度审批规则，只走 RBAC / ABAC / BUDGET / 策略驱动 HITL）
    // ------------------------------------------------------------------

    @Test
    fun `human caller without agent skips the autonomy approval for a write tool`() {
        setCallerJwt("membership_id" to 101L, "user_id" to "alice")
        stubSubjectAccess(membershipId = 101L, agentId = null, toolName = "dynamic_erp_refund")

        val resp = service.decide(
            ProgrammaticDecisionReq(
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write"),
                actionArgs = mapOf("amount" to 100)
            )
        )

        assertTrue(resp.allowed)
        assertEquals("ALLOW", resp.decision)
        assertNull(resp.effectiveAutonomyLevel)
        assertFalse("AGENT_LIFECYCLE" in resp.evaluatedLayers)
        assertFalse("TEMPLATE_BOUNDARY" in resp.evaluatedLayers)
        // 人类路径不得触发自主度审批规则（无 agent 即无 L1_SUPERVISED+write 规则，无审批流）
        Mockito.verifyNoInteractions(approvalService)
    }

    @Test
    fun `human caller still receives policy-driven approval`() {
        setCallerJwt("membership_id" to 101L, "user_id" to "alice")
        stubSubjectAccess(membershipId = 101L, agentId = null, toolName = "dynamic_erp_refund")

        val pdp = mock(IPolicyDecisionService::class.java)
        @Suppress("UNCHECKED_CAST")
        val pdpProvider = mock(ObjectProvider::class.java) as ObjectProvider<IPolicyDecisionService>
        `when`(pdpProvider.ifAvailable).thenReturn(pdp)
        `when`(pdp.decide(anyNonNull(AuthorizationRequest(1L, null, SubjectDescriptor(0L), "", ResourceDescriptor("agent_tool")))))
            .thenReturn(
                AuthorizationDecision(
                    value = AuthorizationDecision.DecisionValue.PERMIT,
                    remediation = RemediationTypeEnum.APPROVAL_REQUIRED,
                    reasonCode = "POLICY_WRITE_APPROVAL"
                )
            )
        val pdpBacked = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            policyDecisionServiceProvider = pdpProvider,
            approvalServiceProvider = approvalProvider
        )
        `when`(
            approvalService.createOrReusePending(
                tenantId = 1L,
                agentId = null,
                agentUuid = null,
                requesterMembershipId = 101L,
                requesterMembershipUuid = "caller",
                onBehalfOfMembershipId = 101L,
                onBehalfOfMembershipUuid = "caller",
                expectedApproverMembershipId = null,
                toolName = "dynamic_erp_refund",
                providerCode = null,
                actionArgs = mapOf("amount" to 100),
                reason = "POLICY_WRITE_APPROVAL",
                bizRef = null,
                callId = null,
                approverRouting = "ON_BEHALF_OF_USER"
            )
        ).thenReturn(
            AgentActionApprovalRecord(
                id = 430L,
                uuid = "appr-human",
                tenantId = 1L,
                requesterMembershipId = 101L,
                requesterMembershipUuid = "caller",
                onBehalfOfMembershipId = 101L,
                onBehalfOfMembershipUuid = "caller",
                toolName = "dynamic_erp_refund",
                actionArgsHash = "hash-100",
                status = "PENDING",
                approverRouting = "ON_BEHALF_OF_USER"
            )
        )

        val resp = pdpBacked.decide(
            ProgrammaticDecisionReq(
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write"),
                actionArgs = mapOf("amount" to 100)
            )
        )

        assertFalse(resp.allowed)
        assertEquals("APPROVAL_REQUIRED", resp.decision)
        assertEquals("POLICY_WRITE_APPROVAL", resp.reasonCode)
        assertNull(resp.effectiveAutonomyLevel)
        assertTrue("HITL" in resp.evaluatedLayers)
        assertEquals("appr-human", resp.remediation?.approvalId)
        assertEquals("ON_BEHALF_OF_USER", resp.remediation?.approverRouting)
    }

    @Test
    fun `delegated approval routes to the department leader of the on-behalf-of member`() {
        stubAgent("L1_SUPERVISED")
        `when`(deptLeaderProvider.ifAvailable).thenReturn(deptLeaderResolver)
        `when`(deptLeaderResolver.resolve(1L, 101L)).thenReturn(777L)
        val leaderBacked = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            approvalServiceProvider = approvalProvider,
            deptLeaderResolverProvider = deptLeaderProvider
        )
        `when`(
            approvalService.createOrReusePending(
                tenantId = 1L,
                agentId = 10L,
                agentUuid = "ag-1",
                requesterMembershipId = 500L,
                requesterMembershipUuid = "ag-1",
                onBehalfOfMembershipId = 101L,
                onBehalfOfMembershipUuid = "mem-alice",
                expectedApproverMembershipId = 777L,
                toolName = "dynamic_erp_refund",
                providerCode = null,
                actionArgs = mapOf("amount" to 200),
                reason = "L1_SUPERVISED_WRITE_APPROVAL_REQUIRED",
                bizRef = null,
                callId = null,
                approverRouting = "DEPARTMENT_LEADER"
            )
        ).thenReturn(
            AgentActionApprovalRecord(
                id = 440L,
                uuid = "appr-dl",
                tenantId = 1L,
                agentId = 10L,
                agentUuid = "ag-1",
                requesterMembershipId = 500L,
                requesterMembershipUuid = "ag-1",
                onBehalfOfMembershipId = 101L,
                onBehalfOfMembershipUuid = "mem-alice",
                expectedApproverMembershipId = 777L,
                toolName = "dynamic_erp_refund",
                actionArgsHash = "hash-200",
                status = "PENDING",
                approverRouting = "DEPARTMENT_LEADER"
            )
        )

        val resp = leaderBacked.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write"),
                actionArgs = mapOf("amount" to 200)
            )
        )

        assertFalse(resp.allowed)
        assertEquals("APPROVAL_REQUIRED", resp.decision)
        assertEquals("appr-dl", resp.remediation?.approvalId)
        assertEquals("DEPARTMENT_LEADER", resp.remediation?.approverRouting)
    }

    @Test
    fun `approver routing falls back to the agent owner when no leader resolves`() {
        stubAgentWithOwner("L1_SUPERVISED", ownerUserId = 900L)
        `when`(deptLeaderProvider.ifAvailable).thenReturn(deptLeaderResolver)
        `when`(deptLeaderResolver.resolve(1L, 101L)).thenReturn(null)
        `when`(membershipProvider.ifAvailable).thenReturn(membershipRepository)
        `when`(membershipRepository.listActiveMembershipsByIdentity(900L)).thenReturn(
            listOf(MembershipEntity(id = 501L, tenantId = 1L, username = "agent-owner"))
        )
        val ownerBacked = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            approvalServiceProvider = approvalProvider,
            membershipRepositoryProvider = membershipProvider,
            deptLeaderResolverProvider = deptLeaderProvider
        )
        `when`(
            approvalService.createOrReusePending(
                tenantId = 1L,
                agentId = 10L,
                agentUuid = "ag-1",
                requesterMembershipId = 500L,
                requesterMembershipUuid = "ag-1",
                onBehalfOfMembershipId = 101L,
                onBehalfOfMembershipUuid = "mem-alice",
                expectedApproverMembershipId = 501L,
                toolName = "dynamic_erp_refund",
                providerCode = null,
                actionArgs = mapOf("amount" to 200),
                reason = "L1_SUPERVISED_WRITE_APPROVAL_REQUIRED",
                bizRef = null,
                callId = null,
                approverRouting = "ON_BEHALF_OF_USER"
            )
        ).thenReturn(
            AgentActionApprovalRecord(
                id = 450L,
                uuid = "appr-owner",
                tenantId = 1L,
                agentId = 10L,
                agentUuid = "ag-1",
                requesterMembershipId = 500L,
                requesterMembershipUuid = "ag-1",
                onBehalfOfMembershipId = 101L,
                onBehalfOfMembershipUuid = "mem-alice",
                expectedApproverMembershipId = 501L,
                toolName = "dynamic_erp_refund",
                actionArgsHash = "hash-200",
                status = "PENDING",
                approverRouting = "ON_BEHALF_OF_USER"
            )
        )

        val resp = ownerBacked.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write"),
                actionArgs = mapOf("amount" to 200)
            )
        )

        assertFalse(resp.allowed)
        assertEquals("APPROVAL_REQUIRED", resp.decision)
        assertEquals("appr-owner", resp.remediation?.approvalId)
        assertEquals("ON_BEHALF_OF_USER", resp.remediation?.approverRouting)
    }

    @Test
    fun `human caller cannot decide for another member`() {
        setCallerJwt("membership_id" to 101L, "user_id" to "alice")
        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, "mem-bob")).thenReturn(999L)
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-bob")).thenReturn(1)

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-bob",
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write")
            )
        )

        assertFalse(resp.allowed)
        assertEquals("DENY", resp.decision)
        assertEquals("SUBJECT_NOT_ALLOWED", resp.reasonCode)
        // 守卫必须先于任何评估被点名主体权限的层级
        assertFalse("RBAC" in resp.evaluatedLayers)
        assertFalse("TEMPLATE_BOUNDARY" in resp.evaluatedLayers)
    }

    @Test
    fun `broker application may still decide for another member`() {
        setCallerJwt("client_id" to "trusted-broker")
        `when`(agentRepo.findBrokerApplicationByClientId("trusted-broker")).thenReturn(
            AgentIdentityRepository.BrokerApplicationRecord(
                id = 80L,
                uuid = "app-80",
                clientId = "trusted-broker",
                tenantId = 1L,
                customClientMetadata = """{"agent_broker_policy":{"enabled":true}}"""
            )
        )
        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, "mem-bob")).thenReturn(999L)
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-bob")).thenReturn(1)
        stubSubjectAccess(membershipId = 999L, agentId = null, toolName = "dynamic_kb_query")

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-bob",
                tool = ProgrammaticToolDescriptor(name = "dynamic_kb_query", category = "connector", riskLevel = "read")
            )
        )

        assertTrue(resp.allowed)
        assertEquals("ALLOW", resp.decision)
        assertNull(resp.effectiveAutonomyLevel)
        assertFalse("TEMPLATE_BOUNDARY" in resp.evaluatedLayers)
    }

    @Test
    fun `approver routing in the response comes from the returned approval row`() {
        stubAgent("L1_SUPERVISED")
        `when`(deptLeaderProvider.ifAvailable).thenReturn(deptLeaderResolver)
        `when`(deptLeaderResolver.resolve(1L, 101L)).thenReturn(777L)
        val leaderBacked = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            approvalServiceProvider = approvalProvider,
            deptLeaderResolverProvider = deptLeaderProvider
        )
        // 复用命中一张落库路由为 OWNER_OR_POLICY_ROLE 的旧行（fresh 计算值是
        // DEPARTMENT_LEADER）：approve 以落库 routing 为准，响应标签必须如实
        // 反映返回的行，不得暴露未被执行的 fresh 标签。
        `when`(
            approvalService.createOrReusePending(
                tenantId = 1L,
                agentId = 10L,
                agentUuid = "ag-1",
                requesterMembershipId = 500L,
                requesterMembershipUuid = "ag-1",
                onBehalfOfMembershipId = 101L,
                onBehalfOfMembershipUuid = "mem-alice",
                expectedApproverMembershipId = 777L,
                toolName = "dynamic_erp_refund",
                providerCode = null,
                actionArgs = mapOf("amount" to 200),
                reason = "L1_SUPERVISED_WRITE_APPROVAL_REQUIRED",
                bizRef = null,
                callId = null,
                approverRouting = "DEPARTMENT_LEADER"
            )
        ).thenReturn(
            AgentActionApprovalRecord(
                id = 410L,
                uuid = "appr-stale",
                tenantId = 1L,
                agentId = 10L,
                agentUuid = "ag-1",
                requesterMembershipId = 500L,
                requesterMembershipUuid = "ag-1",
                onBehalfOfMembershipId = 101L,
                onBehalfOfMembershipUuid = "mem-alice",
                expectedApproverMembershipId = 777L,
                toolName = "dynamic_erp_refund",
                actionArgsHash = "hash-200",
                status = "PENDING",
                approverRouting = "OWNER_OR_POLICY_ROLE",
                expiresAt = OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(10)
            )
        )

        val resp = leaderBacked.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_erp_refund", category = "connector", riskLevel = "write"),
                actionArgs = mapOf("amount" to 200)
            )
        )

        assertFalse(resp.allowed)
        assertEquals("APPROVAL_REQUIRED", resp.decision)
        assertEquals("appr-stale", resp.remediation?.approvalId)
        assertEquals("OWNER_OR_POLICY_ROLE", resp.remediation?.approverRouting)
    }
}
