package net.uiam.agent.decision

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.agent.toolprovider.ToolProviderRepository
import net.uiam.core.context.RequestContext
import java.time.Instant

/**
 * Task 8：`tool_pep_policy` PDP 代查守卫 + `ProgrammaticDecisionContext` 三透传字段。
 *
 * 守卫语义（Review Focus 3）：
 * - `allow_pdp_delegated_check=true` 的 tool_pep_policy 调用方可显式主体代查（不再 SUBJECT_NOT_ALLOWED）；
 * - 请求工具已归属提供方时，提供方必须落在 `allowed_provider_codes` 白名单（空集 = 不限制）
 *   且提供方行启用（status=1 且未软删，Ruling A），否则 DENY PROVIDER_NOT_ALLOWED；
 * - 未注册工具（无归属提供方）不做提供方检查，保持既有 POLICY_FALLBACK 语义；
 * - 缺 `allow_pdp_delegated_check` 的 PEP 调用方保持既有 SUBJECT_NOT_ALLOWED
 *   （主体守卫先于提供方探测守卫）。
 */
class ProgrammaticDecisionToolPepTest {

    private val agentRepo = mock(AgentIdentityRepository::class.java)
    private val templateRepo = mock(AgentTemplateRepository::class.java)
    private val toolAuthzService = mock(ToolAuthorizationService::class.java)
    private val toolAuthzRepo = mock(OutboundToolAuthzRepository::class.java)
    private val toolProviderRepo = mock(ToolProviderRepository::class.java)

    private lateinit var service: ProgrammaticDecisionService

    @BeforeEach
    fun setUp() {
        service = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            policyDecisionServiceProvider = null,
            approvalServiceProvider = null,
            toolProviderRepository = toolProviderRepo
        )
        RequestContext.setTenantId(1L)
        RequestContext.setTenantCode("acme")
        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, "mem-alice")).thenReturn(101L)
        // Task 9 实时吊销门禁：新增状态直查桩（在册启用）
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-alice")).thenReturn(1)
        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, "mem-bob")).thenReturn(999L)
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-bob")).thenReturn(1)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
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

    /** PEP M2M 调用方：client_id claim + 挂 tool_pep_policy 的应用元数据。 */
    private fun stubPepCaller(clientId: String, policyJson: String) {
        setCallerJwt("client_id" to clientId)
        `when`(agentRepo.findBrokerApplicationByClientId(clientId)).thenReturn(
            AgentIdentityRepository.BrokerApplicationRecord(
                id = 80L,
                uuid = "app-80",
                clientId = clientId,
                tenantId = 1L,
                customClientMetadata = policyJson
            )
        )
    }

    private fun pepPolicyJson(allowDelegatedCheck: Boolean, codes: String = """["acme"]"""): String =
        """{"tool_pep_policy":{"enabled":true,"allowed_provider_codes":$codes,"allow_pdp_delegated_check":$allowDelegatedCheck}}"""

    private fun stubSubjectAccess(membershipId: Long, toolName: String) {
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findMatchingRules(1L, toolName, null, membershipId, emptySet(), emptySet()))
            .thenReturn(emptyList())
    }

    private fun stubToolFound(toolName: String) {
        // 纯 raw 值桩（authorities 恒为空集映射出的空 list）——避开 Mockito 泛型
        // eq(T) 在 Kotlin 下的 null 返回坑（照 AndCallbackTest 的 eqNonNull 意图）
        `when`(toolAuthzService.evaluate(1L, toolName, emptyList())).thenReturn(
            ToolAuthorization.Allowed(AgentToolEntity(id = 1L, tenantId = 1L, name = toolName, status = 1))
        )
    }

    private fun stubToolNotFound(toolName: String) {
        `when`(toolAuthzService.evaluate(1L, toolName, emptyList())).thenReturn(
            ToolAuthorization.Denied(ToolAuthorizationService.REASON_TOOL_NOT_FOUND, "not found", null)
        )
    }

    @Test
    fun `tool pep policy allows delegated check with explicit subject`() {
        stubPepCaller("pep-acme", pepPolicyJson(allowDelegatedCheck = true))
        `when`(toolProviderRepo.findProviderCodeByToolName(1L, "crm_customer_read")).thenReturn("acme")
        `when`(toolProviderRepo.findEnabledProviderCodeByToolName(1L, "crm_customer_read")).thenReturn("acme")
        stubSubjectAccess(membershipId = 101L, toolName = "crm_customer_read")
        stubToolFound("crm_customer_read")

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", category = "connector", riskLevel = "read")
            )
        )

        // 不再 SUBJECT_NOT_ALLOWED，走完 RBAC 放行
        assertTrue(resp.allowed)
        assertEquals("ALLOW", resp.decision)
        assertTrue("RBAC" in resp.evaluatedLayers)
    }

    @Test
    fun `tool from another provider is denied with PROVIDER_NOT_ALLOWED`() {
        stubPepCaller("pep-acme", pepPolicyJson(allowDelegatedCheck = true))
        `when`(toolProviderRepo.findProviderCodeByToolName(1L, "feishu_msg_send")).thenReturn("feishu")
        `when`(toolProviderRepo.findEnabledProviderCodeByToolName(1L, "feishu_msg_send")).thenReturn("feishu")
        stubSubjectAccess(membershipId = 101L, toolName = "feishu_msg_send")

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "feishu_msg_send", category = "connector", riskLevel = "read")
            )
        )

        // Review Focus 3：白名单外提供方探测必须 fail-closed，且先于 RBAC 层
        assertFalse(resp.allowed)
        assertEquals("DENY", resp.decision)
        assertEquals("PROVIDER_NOT_ALLOWED", resp.reasonCode)
        assertFalse("RBAC" in resp.evaluatedLayers)
    }

    @Test
    fun `tool of a disabled provider is denied with PROVIDER_NOT_ALLOWED`() {
        stubPepCaller("pep-acme", pepPolicyJson(allowDelegatedCheck = true))
        // 提供方行仍可解析（agent_tools.provider_id 命中），但 status=0 → 启用版解析为 null
        `when`(toolProviderRepo.findProviderCodeByToolName(1L, "crm_customer_read")).thenReturn("acme")
        `when`(toolProviderRepo.findEnabledProviderCodeByToolName(1L, "crm_customer_read")).thenReturn(null)
        stubSubjectAccess(membershipId = 101L, toolName = "crm_customer_read")

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", category = "connector", riskLevel = "read")
            )
        )

        // Ruling A：停用提供方的 PEP 凭据不得代查该提供方仍注册的工具
        assertFalse(resp.allowed)
        assertEquals("DENY", resp.decision)
        assertEquals("PROVIDER_NOT_ALLOWED", resp.reasonCode)
        assertFalse("RBAC" in resp.evaluatedLayers)
    }

    @Test
    fun `unregistered tool under pep caller keeps policy fallback`() {
        stubPepCaller("pep-acme", pepPolicyJson(allowDelegatedCheck = true))
        `when`(toolProviderRepo.findProviderCodeByToolName(1L, "dynamic_kb_query")).thenReturn(null)
        stubSubjectAccess(membershipId = 101L, toolName = "dynamic_kb_query")
        stubToolNotFound("dynamic_kb_query")

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_kb_query", category = "connector", riskLevel = "read")
            )
        )

        // 工具未归属任何提供方 → 不做提供方检查，POLICY_FALLBACK 语义照旧
        assertTrue(resp.allowed)
        assertEquals("ALLOW", resp.decision)
        assertTrue("RBAC" in resp.evaluatedLayers)
    }

    @Test
    fun `pep policy without delegated check flag keeps old subject guard`() {
        stubPepCaller("pep-acme", pepPolicyJson(allowDelegatedCheck = false))
        // 工具同时命中提供方探测条件（他方提供方）——主体守卫必须先行
        `when`(toolProviderRepo.findProviderCodeByToolName(1L, "feishu_msg_send")).thenReturn("feishu")
        `when`(toolProviderRepo.findEnabledProviderCodeByToolName(1L, "feishu_msg_send")).thenReturn("feishu")

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-bob",
                tool = ProgrammaticToolDescriptor(name = "feishu_msg_send", category = "connector", riskLevel = "read")
            )
        )

        assertFalse(resp.allowed)
        assertEquals("DENY", resp.decision)
        assertEquals("SUBJECT_NOT_ALLOWED", resp.reasonCode)
        assertFalse("RBAC" in resp.evaluatedLayers)
    }

    @Test
    fun `context carries caller jti act chain api key uuid into wire req`() {
        // 既有 Broker 放行分支 + 三字段 context：仅编译与透传保真（wire 快照由 Task 4 机制管）
        setCallerJwt("client_id" to "trusted-broker")
        `when`(agentRepo.findBrokerApplicationByClientId("trusted-broker")).thenReturn(
            AgentIdentityRepository.BrokerApplicationRecord(
                id = 81L,
                uuid = "app-81",
                clientId = "trusted-broker",
                tenantId = 1L,
                customClientMetadata = """{"agent_broker_policy":{"enabled":true}}"""
            )
        )
        stubSubjectAccess(membershipId = 999L, toolName = "dynamic_kb_query")
        stubToolNotFound("dynamic_kb_query")

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-bob",
                tool = ProgrammaticToolDescriptor(name = "dynamic_kb_query", category = "connector", riskLevel = "read"),
                context = ProgrammaticDecisionContext(
                    callerJti = "jti-123",
                    callerActChain = """[{"sub":"svc-pep","act":{"sub":"pep-acme"}}]""",
                    callerApiKeyUuid = "ak-uuid-9"
                )
            )
        )

        assertTrue(resp.allowed)
        assertEquals("ALLOW", resp.decision)
    }
}
