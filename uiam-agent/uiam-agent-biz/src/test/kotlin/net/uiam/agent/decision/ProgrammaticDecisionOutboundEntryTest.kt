package net.uiam.agent.decision

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.immunity.AgentAnomalyDetector
import net.uiam.agent.outbound.repository.OutboundToolAuthzRecord
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.audit.service.IAuditLogService
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.core.context.RequestContext

/**
 * [ProgrammaticDecisionService.decideForOutbound]：出站授权专用的同模块入口
 * （不写审计/风险计数、可预置目标员工、未注册工具即拒）。
 */
class ProgrammaticDecisionOutboundEntryTest {

    private val agentRepo = mock(AgentIdentityRepository::class.java)
    private val templateRepo = mock(AgentTemplateRepository::class.java)
    private val toolAuthzService = mock(ToolAuthorizationService::class.java)
    private val toolAuthzRepo = mock(OutboundToolAuthzRepository::class.java)
    private val approvalService = mock(AgentActionApprovalService::class.java)
    private val auditLogService = mock(IAuditLogService::class.java)
    private val anomalyDetector = mock(AgentAnomalyDetector::class.java)

    @Suppress("UNCHECKED_CAST")
    private val approvalProvider = mock(ObjectProvider::class.java) as ObjectProvider<AgentActionApprovalService>

    @Suppress("UNCHECKED_CAST")
    private val auditProvider = mock(ObjectProvider::class.java) as ObjectProvider<IAuditLogService>

    @Suppress("UNCHECKED_CAST")
    private val anomalyProvider = mock(ObjectProvider::class.java) as ObjectProvider<AgentAnomalyDetector>

    private lateinit var service: ProgrammaticDecisionService

    @BeforeEach
    fun setUp() {
        `when`(approvalProvider.ifAvailable).thenReturn(approvalService)
        `when`(auditProvider.ifAvailable).thenReturn(auditLogService)
        `when`(anomalyProvider.ifAvailable).thenReturn(anomalyDetector)
        service = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            approvalServiceProvider = approvalProvider,
            auditLogServiceProvider = auditProvider,
            anomalyDetectorProvider = anomalyProvider
        )
        RequestContext.setTenantId(1L)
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

    private fun <T> anyNonNull(fallback: T): T {
        Mockito.any<T>()
        return fallback
    }

    private fun setCallerJwt(vararg claims: Pair<String, Any>) {
        val builder = Jwt.withTokenValue("tok").header("alg", "RS256").subject("caller")
        claims.forEach { (k, v) -> builder.claim(k, v) }
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(builder.build())
    }

    @Test
    fun `unregistered tool without explicit ALLOW rule is denied with TOOL_AUTHZ_NOT_GRANTED`() {
        `when`(toolAuthzRepo.findMatchingRules(1L, "github_pr", 10L, 50L, emptySet(), emptySet())).thenReturn(emptyList())

        val out = service.decideForOutbound(
            ProgrammaticDecisionReq(agentUuid = "ag-1", subjectMembershipUuid = "mem-1", tool = ProgrammaticToolDescriptor(name = "github_pr")),
            target = OutboundPdpTarget(50L, "mem-1")
        )

        assertEquals("DENY", out.resp.decision)
        assertEquals("TOOL_AUTHZ_NOT_GRANTED", out.resp.reasonCode)
        assertEquals(10L, out.agent?.id)
    }

    @Test
    fun `unregistered tool with explicit ALLOW rule still passes RBAC`() {
        `when`(
            toolAuthzRepo.findMatchingRules(1L, "github_pr", 10L, 50L, emptySet(), emptySet())
        ).thenReturn(listOf(OutboundToolAuthzRecord(effect = "ALLOW", outboundProviderCode = "feishu")))

        val out = service.decideForOutbound(
            ProgrammaticDecisionReq(agentUuid = "ag-1", subjectMembershipUuid = "mem-1", tool = ProgrammaticToolDescriptor(name = "github_pr")),
            target = OutboundPdpTarget(50L, "mem-1")
        )

        assertEquals("ALLOW", out.resp.decision)
        assertEquals("feishu", out.allowRuleProviderCode)
    }

    @Test
    fun `plain decide keeps POLICY_FALLBACK for unregistered tools`() {
        `when`(toolAuthzRepo.findMatchingRules(1L, "github_pr", 10L, 50L, emptySet(), emptySet())).thenReturn(emptyList())

        val resp = service.decide(
            ProgrammaticDecisionReq(agentUuid = "ag-1", subjectMembershipUuid = "mem-1", tool = ProgrammaticToolDescriptor(name = "github_pr"))
        )

        assertEquals("ALLOW", resp.decision)
    }

    @Test
    fun `machine token membership without user_id falls back to the preset target`() {
        setCallerJwt("membership_id" to 99L)
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 99L)).thenReturn(setOf(2L))
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, 99L)).thenReturn(setOf(3L))
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, 99L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findMatchingRules(1L, "t", 10L, 99L, setOf(2L), setOf(3L)))
            .thenReturn(listOf(OutboundToolAuthzRecord(effect = "DENY")))

        val out = service.decideForOutbound(
            ProgrammaticDecisionReq(agentUuid = "ag-1", tool = ProgrammaticToolDescriptor(name = "t")),
            target = OutboundPdpTarget(99L, null)
        )

        // 规则查询必须落在预置成员 99L 上（Agent 自身成员是 500L）
        assertEquals("DENY", out.resp.decision)
        assertEquals("TOOL_POLICY_DENIED", out.resp.reasonCode)
    }

    @Test
    fun `delegated token with membership_id but no user_id is treated as human-delegated`() {
        setCallerJwt("membership_id" to 50L, "act" to mapOf("sub" to "ag-1"))
        // L1_SUPERVISED + write → 必走审批，便于断言审批单的主体字段
        `when`(agentRepo.findByUuid("ag-1")).thenReturn(
            AgentIdentityEntity(
                id = 10L, uuid = "ag-1", tenantId = 1L, membershipId = 500L,
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE, autonomyLevel = "L1_SUPERVISED"
            )
        )
        `when`(agentRepo.resolveAgentMembershipId(anyNonNull(AgentIdentityEntity()))).thenReturn(500L)
        // 显式 ALLOW 规则让工具通过 RBAC，才能走到审批环节
        `when`(toolAuthzRepo.findMatchingRules(1L, "t", 10L, 50L, emptySet(), emptySet()))
            .thenReturn(listOf(OutboundToolAuthzRecord(effect = "ALLOW")))

        val out = service.decideForOutbound(
            ProgrammaticDecisionReq(agentUuid = "ag-1", tool = ProgrammaticToolDescriptor(name = "t", riskLevel = "write")),
            target = OutboundPdpTarget(50L, "mem-1", providerCode = "feishu")
        )

        // 整参等值校验：任何一位不符 Mockito 都会报出实际入参
        verify(approvalService).createOrReusePending(
            1L, 10L, "ag-1", 500L, "ag-1",
            50L, "mem-1",
            null, "t", "feishu", null,
            "L1_SUPERVISED_WRITE_APPROVAL_REQUIRED", null, null, "ON_BEHALF_OF_USER"
        )
    }

    @Test
    fun `decideForOutbound writes no audit and records no anomaly`() {
        `when`(toolAuthzRepo.findMatchingRules(1L, "t", 10L, 50L, emptySet(), emptySet()))
            .thenReturn(listOf(OutboundToolAuthzRecord(effect = "ALLOW")))

        service.decideForOutbound(
            ProgrammaticDecisionReq(agentUuid = "ag-1", subjectMembershipUuid = "mem-1", tool = ProgrammaticToolDescriptor(name = "t")),
            target = OutboundPdpTarget(50L, "mem-1")
        )

        verifyNoInteractions(auditLogService, anomalyDetector)
    }

    @Test
    fun `plain decide still writes exactly one audit record`() {
        `when`(toolAuthzRepo.findMatchingRules(1L, "t", 10L, 50L, emptySet(), emptySet()))
            .thenReturn(listOf(OutboundToolAuthzRecord(effect = "ALLOW")))

        service.decide(
            ProgrammaticDecisionReq(agentUuid = "ag-1", subjectMembershipUuid = "mem-1", tool = ProgrammaticToolDescriptor(name = "t"))
        )

        verify(auditLogService).saveAsync(org.mockito.ArgumentMatchers.any(AuditLogEntity::class.java) ?: AuditLogEntity())
        verify(anomalyDetector).recordDecisionOutcome(1L, "ag-1", "ALLOW", null)
    }

    @Test
    fun `missing agent uuid is denied and outcome carries no agent`() {
        val out = service.decideForOutbound(
            ProgrammaticDecisionReq(agentUuid = "ghost", subjectMembershipUuid = "mem-1", tool = ProgrammaticToolDescriptor(name = "t")),
            target = OutboundPdpTarget(50L, "mem-1")
        )

        assertEquals("DENY", out.resp.decision)
        assertEquals("AGENT_NOT_FOUND", out.resp.reasonCode)
        assertNull(out.agent)
    }
}
