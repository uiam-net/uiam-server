package net.uiam.agent.decision

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import org.mockito.kotlin.anyOrNull
import org.mockito.kotlin.eq
import org.mockito.kotlin.verify
import org.mockito.kotlin.whenever
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.approval.repository.AgentActionApprovalRecord
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.agent.approval.service.MandateVerifyResult
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.agent.outbound.domain.req.OutboundToolAuthzCreateReq
import net.uiam.agent.outbound.repository.OutboundGrantRepository
import net.uiam.agent.outbound.repository.OutboundProviderRepository
import net.uiam.agent.outbound.repository.OutboundToolAuthzRecord
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.outbound.service.OutboundProviderAdminService
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.core.context.RequestContext
import net.uiam.core.service.security.SecretEncryptionService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant

/**
 * 逐工具显式授权规则扩展 `REQUIRE_APPROVAL`（HITL）+ 列表按 `tool_name`/`effect` 筛选单测。
 */
class ToolPolicyRequireApprovalTest {

    private val agentRepo = mock(AgentIdentityRepository::class.java)
    private val templateRepo = mock(AgentTemplateRepository::class.java)
    private val toolAuthzService = mock(ToolAuthorizationService::class.java)
    private val toolAuthzRepo = mock(OutboundToolAuthzRepository::class.java)
    private val approvalService = mock(AgentActionApprovalService::class.java)
    @Suppress("UNCHECKED_CAST")
    private val approvalProvider = mock(ObjectProvider::class.java) as ObjectProvider<AgentActionApprovalService>

    private lateinit var pdp: ProgrammaticDecisionService

    @BeforeEach
    fun setUp() {
        `when`(approvalProvider.ifAvailable).thenReturn(approvalService)
        pdp = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            policyDecisionServiceProvider = null,
            approvalServiceProvider = approvalProvider,
        )
        RequestContext.setTenant(1L, "acme")
        RequestContext.setUserId(100L)
        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, "mem-alice")).thenReturn(101L)
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-alice")).thenReturn(1)
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, 101L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 101L)).thenReturn(setOf(10L))
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, 101L)).thenReturn(emptySet())

        val jwt = Jwt.withTokenValue("tok")
            .header("alg", "RS256")
            .subject("caller")
            .claim("membership_uuid", "mem-alice")
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build()
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(jwt)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    private fun rule(effect: String, toolName: String = "acme.rest.leads", outboundProvider: String? = null) =
        OutboundToolAuthzRecord(
            id = 1L,
            uuid = "rule-1",
            tenantId = 1L,
            toolName = toolName,
            subjectType = "ROLE",
            subjectId = 10L,
            effect = effect,
            outboundProviderCode = outboundProvider,
            status = 1,
        )

    private fun stubApprovalCreated(uuid: String = "appr-1") {
        whenever(
            approvalService.createOrReusePending(
                tenantId = eq(1L),
                agentId = anyOrNull(),
                agentUuid = anyOrNull(),
                requesterMembershipId = any(),
                requesterMembershipUuid = any(),
                onBehalfOfMembershipId = anyOrNull(),
                onBehalfOfMembershipUuid = anyOrNull(),
                expectedApproverMembershipId = anyOrNull(),
                toolName = any(),
                providerCode = anyOrNull(),
                actionArgs = anyOrNull(),
                reason = anyOrNull(),
                bizRef = anyOrNull(),
                callId = anyOrNull(),
                approverRouting = anyOrNull(),
            )
        ).thenReturn(
            AgentActionApprovalRecord(
                id = 99L,
                uuid = uuid,
                tenantId = 1L,
                toolName = "acme.rest.leads",
                actionArgsHash = "sha256-abc",
                status = "PENDING",
                approverRouting = "OWNER_OR_POLICY_ROLE",
            )
        )
    }

    @Test
    fun `REQUIRE_APPROVAL rule triggers HITL approval required on human tool path`() {
        whenever(toolAuthzRepo.findMatchingRules(1L, "acme.rest.leads", null, 101L, setOf(10L), emptySet()))
            .thenReturn(listOf(rule("REQUIRE_APPROVAL")))
        whenever(toolAuthzService.evaluate(eq(1L), eq("acme.rest.leads"), any()))
            .thenReturn(ToolAuthorization.Allowed(AgentToolEntity(name = "acme.rest.leads")))
        stubApprovalCreated("appr-hitl-1")

        val resp = pdp.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "acme.rest.leads", category = "rest_api", riskLevel = "write"),
            )
        )

        assertFalse(resp.allowed)
        assertEquals("APPROVAL_REQUIRED", resp.decision)
        assertEquals("TOOL_POLICY_REQUIRE_APPROVAL", resp.reasonCode)
        assertEquals("appr-hitl-1", resp.remediation?.approvalId)
        assertTrue(resp.evaluatedLayers.contains("HITL"))
    }

    @Test
    fun `DENY overrides REQUIRE_APPROVAL and REQUIRE_APPROVAL tightens ALLOW`() {
        // 1. DENY + REQUIRE_APPROVAL -> DENY wins
        whenever(toolAuthzRepo.findMatchingRules(1L, "acme.rest.leads", null, 101L, setOf(10L), emptySet()))
            .thenReturn(listOf(rule("REQUIRE_APPROVAL"), rule("DENY")))

        val denied = pdp.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "acme.rest.leads", category = "rest_api", riskLevel = "write"),
            )
        )
        assertFalse(denied.allowed)
        assertEquals("DENY", denied.decision)
        assertEquals("TOOL_POLICY_DENIED", denied.reasonCode)

        // 2. ALLOW + REQUIRE_APPROVAL -> APPROVAL_REQUIRED wins
        whenever(toolAuthzRepo.findMatchingRules(1L, "acme.rest.leads", null, 101L, setOf(10L), emptySet()))
            .thenReturn(listOf(rule("ALLOW"), rule("REQUIRE_APPROVAL")))
        stubApprovalCreated("appr-tight-1")

        val tightened = pdp.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "acme.rest.leads", category = "rest_api", riskLevel = "write"),
            )
        )
        assertFalse(tightened.allowed)
        assertEquals("APPROVAL_REQUIRED", tightened.decision)
        assertEquals("TOOL_POLICY_REQUIRE_APPROVAL", tightened.reasonCode)
    }

    @Test
    fun `REQUIRE_APPROVAL does not bypass missing RBAC required_permission on registered tool`() {
        whenever(toolAuthzRepo.findMatchingRules(1L, "acme.lead.follow", null, 101L, setOf(10L), emptySet()))
            .thenReturn(listOf(rule("REQUIRE_APPROVAL", toolName = "acme.lead.follow")))
        whenever(toolAuthzService.evaluate(eq(1L), eq("acme.lead.follow"), any()))
            .thenReturn(ToolAuthorization.Denied("PERMISSION_DENIED", "缺少权限", "lead:write"))

        val resp = pdp.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "acme.lead.follow", category = "business_mcp", riskLevel = "write"),
            )
        )

        assertFalse(resp.allowed)
        assertEquals("DENY", resp.decision)
        assertEquals("PERMISSION_DENIED", resp.reasonCode)
    }

    @Test
    fun `REQUIRE_APPROVAL allows once valid mandate token is presented`() {
        whenever(toolAuthzRepo.findMatchingRules(1L, "acme.rest.leads", null, 101L, setOf(10L), emptySet()))
            .thenReturn(listOf(rule("REQUIRE_APPROVAL")))
        whenever(toolAuthzService.evaluate(eq(1L), eq("acme.rest.leads"), any()))
            .thenReturn(ToolAuthorization.Allowed(AgentToolEntity(name = "acme.rest.leads")))
        whenever(approvalService.verifyAndConsumeMandate(eq(1L), eq("mandate-ok"), eq("acme.rest.leads"), anyOrNull()))
            .thenReturn(MandateVerifyResult.VALID_CONSUMED)

        val resp = pdp.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "acme.rest.leads", category = "rest_api", riskLevel = "write"),
                mandateToken = "mandate-ok",
            )
        )

        assertTrue(resp.allowed)
        assertEquals("ALLOW", resp.decision)
    }

    @Test
    fun `admin service accepts REQUIRE_APPROVAL and forwards toolName filter to repository`() {
        val providerRepo = mock(OutboundProviderRepository::class.java)
        val grantRepo = mock(OutboundGrantRepository::class.java)
        val secretSvc = mock(SecretEncryptionService::class.java)
        val adminService = OutboundProviderAdminService(
            providerRepo, grantRepo, toolAuthzRepo, agentRepo, secretSvc
        )
        whenever(toolAuthzRepo.resolveRoleIdByUuid(1L, "role-uuid-1")).thenReturn(10L)
        whenever(toolAuthzRepo.nextId()).thenReturn(777L)

        val created = adminService.createToolAuthz(
            OutboundToolAuthzCreateReq(
                toolName = "acme.rest.leads",
                subjectType = "ROLE",
                subjectUuid = "role-uuid-1",
                effect = "require_approval",
            )
        )
        assertEquals("REQUIRE_APPROVAL", created.effect)
        assertEquals("acme.rest.leads", created.toolName)

        // invalid effect rejected
        assertThrows(ProblemException::class.java) {
            adminService.createToolAuthz(
                OutboundToolAuthzCreateReq(
                    toolName = "acme.rest.leads",
                    subjectType = "ROLE",
                    subjectUuid = "role-uuid-1",
                    effect = "MAYBE",
                )
            )
        }

        // filter passthrough
        whenever(toolAuthzRepo.pageByTenant(1L, 1L, 20L, "acme.rest.leads", "REQUIRE_APPROVAL"))
            .thenReturn(PageResult.of(emptyList(), 0L, 1L, 20L))
        adminService.pageToolAuthz(1L, 20L, "acme.rest.leads", "REQUIRE_APPROVAL")
        verify(toolAuthzRepo).pageByTenant(1L, 1L, 20L, "acme.rest.leads", "REQUIRE_APPROVAL")
    }

    @Test
    fun `decideForOutbound honors REQUIRE_APPROVAL on unregistered outbound tool and propagates providerCode`() {
        whenever(toolAuthzRepo.findMatchingRules(1L, "send_feishu_msg", null, 101L, setOf(10L), emptySet()))
            .thenReturn(listOf(rule("REQUIRE_APPROVAL", toolName = "send_feishu_msg", outboundProvider = "feishu")))
        whenever(toolAuthzService.evaluate(eq(1L), eq("send_feishu_msg"), any()))
            .thenReturn(ToolAuthorization.Denied(ToolAuthorizationService.REASON_TOOL_NOT_FOUND, "not found", null))
        stubApprovalCreated("appr-outbound-1")

        val pending = pdp.decideForOutbound(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "send_feishu_msg", category = "connector", riskLevel = "write"),
            ),
            target = null,
        )
        assertFalse(pending.resp.allowed)
        assertEquals("APPROVAL_REQUIRED", pending.resp.decision)
        assertEquals("TOOL_POLICY_REQUIRE_APPROVAL", pending.resp.reasonCode)
        assertEquals("feishu", pending.allowRuleProviderCode)

        whenever(approvalService.verifyAndConsumeMandate(eq(1L), eq("mandate-outbound-ok"), eq("send_feishu_msg"), anyOrNull()))
            .thenReturn(MandateVerifyResult.VALID_CONSUMED)
        val allowed = pdp.decideForOutbound(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "send_feishu_msg", category = "connector", riskLevel = "write"),
                mandateToken = "mandate-outbound-ok",
            ),
            target = null,
        )
        assertTrue(allowed.resp.allowed)
        assertEquals("ALLOW", allowed.resp.decision)
        assertEquals("feishu", allowed.allowRuleProviderCode)
    }

    @Test
    fun `REQUIRE_APPROVAL triggers HITL on agent path even for read tool under L2_BOUNDED`() {
        val agent = net.uiam.agent.domain.entity.AgentIdentityEntity(
            id = 55L,
            uuid = "agent-uuid-55",
            tenantId = 1L,
            agentCode = "sales-bot",
            autonomyLevel = "L2_BOUNDED",
            lifecycleStatus = "ACTIVE",
        )
        whenever(agentRepo.findByUuid("agent-uuid-55")).thenReturn(agent)
        whenever(toolAuthzRepo.findMatchingRules(1L, "acme.customer.get", 55L, 101L, setOf(10L), emptySet()))
            .thenReturn(listOf(rule("REQUIRE_APPROVAL", toolName = "acme.customer.get")))
        whenever(toolAuthzService.evaluate(eq(1L), eq("acme.customer.get"), any()))
            .thenReturn(ToolAuthorization.Allowed(AgentToolEntity(name = "acme.customer.get")))
        stubApprovalCreated("appr-agent-1")

        val resp = pdp.decide(
            ProgrammaticDecisionReq(
                agentUuid = "agent-uuid-55",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "acme.customer.get", category = "business_mcp", riskLevel = "read"),
            )
        )

        assertFalse(resp.allowed)
        assertEquals("APPROVAL_REQUIRED", resp.decision)
        assertEquals("TOOL_POLICY_REQUIRE_APPROVAL", resp.reasonCode)
        assertEquals("appr-agent-1", resp.remediation?.approvalId)
    }
}
