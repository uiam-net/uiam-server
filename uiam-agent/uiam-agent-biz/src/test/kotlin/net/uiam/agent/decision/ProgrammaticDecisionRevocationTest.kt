package net.uiam.agent.decision

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.agent.outbound.repository.OutboundToolAuthzRecord
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.agent.toolprovider.ToolProviderRepository
import net.uiam.authn.domain.dto.ApiKeyLiveStatus
import net.uiam.authn.service.IPersonalApiKeyService
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.core.context.RequestContext
import java.time.Instant

/**
 * Task 9：PDP 实时吊销三道硬门禁 + 受限 PAT 角色裁切。
 *
 * 门禁语义（在 resolveTargetSubject 之后、任何 RBAC 规则查询之前）：
 * 1. 目标主体成员 uuid 在册但 status != 1 → DENY SUBJECT_DISABLED（禁用 ≠ 不存在）；
 * 2. context.caller_jti 命中 token 黑名单 → DENY TOKEN_REVOKED
 *    （无黑名单服务 fail-open；服务在位但抛异常 fail-closed）；
 * 3. context.caller_api_key_uuid 查无 / 非活跃 → DENY API_KEY_REVOKED；
 *    role_scope=custom 时生效角色 = PAT effective_role_ids ∩ 主体角色，
 *    权限码与 findMatchingRules 的 roleIds 同源取裁切后集合（Review Focus 2）。
 *
 * 另含 Task 8 复审三项 carried-pointer 回归：
 * - PROVIDER_NOT_ALLOWED 的 wire reason 不泄露归属提供方 code；
 * - tool_pep_policy 调用方遇提供方目录缺失时 fail-closed；
 * - 调用方应用记录只解析一次（broker policy 与 tool_pep_policy 同源）。
 */
class ProgrammaticDecisionRevocationTest {

    private val agentRepo = mock(AgentIdentityRepository::class.java)
    private val templateRepo = mock(AgentTemplateRepository::class.java)
    private val toolAuthzService = mock(ToolAuthorizationService::class.java)
    private val toolAuthzRepo = mock(OutboundToolAuthzRepository::class.java)
    private val toolProviderRepo = mock(ToolProviderRepository::class.java)
    private val blacklistService = mock(ITokenBlacklistService::class.java)
    private val apiKeyService = mock(IPersonalApiKeyService::class.java)

    @Suppress("UNCHECKED_CAST")
    private val blacklistProvider = mock(ObjectProvider::class.java) as ObjectProvider<ITokenBlacklistService>

    @Suppress("UNCHECKED_CAST")
    private val apiKeyProvider = mock(ObjectProvider::class.java) as ObjectProvider<IPersonalApiKeyService>

    private lateinit var service: ProgrammaticDecisionService

    @Suppress("UNCHECKED_CAST")
    private fun <T> captureNonNull(captor: ArgumentCaptor<T>, fallback: T): T {
        captor.capture()
        return fallback
    }

    @BeforeEach
    fun setUp() {
        `when`(blacklistProvider.ifAvailable).thenReturn(blacklistService)
        `when`(apiKeyProvider.ifAvailable).thenReturn(apiKeyService)
        service = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            toolProviderRepository = toolProviderRepo,
            policyDecisionServiceProvider = null,
            approvalServiceProvider = null,
            tokenBlacklistServiceProvider = blacklistProvider,
            personalApiKeyServiceProvider = apiKeyProvider
        )
        RequestContext.setTenantId(1L)
        RequestContext.setTenantCode("acme")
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

    /** 注册 Broker 应用（M2M 代查，agent_broker_policy.enabled=true）。 */
    private fun stubBrokerCaller(clientId: String = "trusted-broker") {
        setCallerJwt("client_id" to clientId)
        `when`(agentRepo.findBrokerApplicationByClientId(clientId)).thenReturn(
            AgentIdentityRepository.BrokerApplicationRecord(
                id = 81L,
                uuid = "app-81",
                clientId = clientId,
                tenantId = 1L,
                customClientMetadata = """{"agent_broker_policy":{"enabled":true}}"""
            )
        )
    }

    /** tool_pep_policy 调用方（allow_pdp_delegated_check=true）。 */
    private fun stubPepCaller(clientId: String = "pep-acme", allowedCodes: String = """["acme"]""") {
        setCallerJwt("client_id" to clientId)
        `when`(agentRepo.findBrokerApplicationByClientId(clientId)).thenReturn(
            AgentIdentityRepository.BrokerApplicationRecord(
                id = 80L,
                uuid = "app-80",
                clientId = clientId,
                tenantId = 1L,
                customClientMetadata =
                    """{"tool_pep_policy":{"enabled":true,"allowed_provider_codes":$allowedCodes,"allow_pdp_delegated_check":true}}"""
            )
        )
    }

    private fun stubSubjectLoadout(membershipId: Long, status: Int = 1) {
        val uuid = "mem-alice"
        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, uuid)).thenReturn(membershipId)
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, uuid)).thenReturn(status)
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, membershipId)).thenReturn(emptySet())
    }

    private fun stubToolFound(toolName: String) {
        `when`(toolAuthzService.evaluate(Mockito.eq(1L), Mockito.anyString(), Mockito.anyCollection()))
            .thenReturn(ToolAuthorization.Allowed(AgentToolEntity(id = 1L, tenantId = 1L, name = toolName, status = 1)))
    }

    private fun stubToolNotFound(toolName: String) {
        `when`(toolAuthzService.evaluate(Mockito.eq(1L), Mockito.anyString(), Mockito.anyCollection()))
            .thenReturn(ToolAuthorization.Denied(ToolAuthorizationService.REASON_TOOL_NOT_FOUND, "not found", null))
    }

    /** 门禁生效的负面断言：规则查询与权限装载绝不发生（raw 参数精确匹配）。 */
    private fun neverRuleQuery(toolName: String, membershipId: Long) {
        verify(toolAuthzRepo, never()).findMatchingRules(1L, toolName, null, membershipId, emptySet(), emptySet())
        verify(toolAuthzRepo, never()).findPermissionCodesByMembership(1L, membershipId)
    }

    // ---- 门禁 1：目标主体成员禁用 ----

    @Test
    fun `disabled membership is denied with SUBJECT_DISABLED`() {
        setCallerJwt("membership_id" to 50L, "user_id" to 50L, "membership_uuid" to "mem-1")
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-1")).thenReturn(0)

        val resp = service.decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "t", riskLevel = "read"))
        )

        assertEquals("DENY", resp.decision)
        assertEquals("SUBJECT_DISABLED", resp.reasonCode)
        // 门禁必须发生在任何 RBAC 规则查询之前
        neverRuleQuery("t", 50L)
    }

    @Test
    fun `preset target of outbound path is also status checked`() {
        // Review Focus 1：出站侧预置 target（M2M 代查）路径同样吃到状态门禁
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-1")).thenReturn(0)

        val out = service.decideForOutbound(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "t", riskLevel = "read")),
            target = OutboundPdpTarget(50L, "mem-1")
        )

        assertEquals("DENY", out.resp.decision)
        assertEquals("SUBJECT_DISABLED", out.resp.reasonCode)
        neverRuleQuery("t", 50L)
    }

    @Test
    fun `missing membership uuid does not fake SUBJECT_DISABLED`() {
        // uuid 不在册（findMembershipStatusByUuid → null）：显式路径由既有
        // MEMBERSHIP_NOT_FOUND 兜底；此处走预置 target，仅核验门禁不误伤
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-1")).thenReturn(null)
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 50L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, 50L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, 50L)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findMatchingRules(1L, "t", null, 50L, emptySet(), emptySet())).thenReturn(emptyList())
        stubToolNotFound("t")

        val out = service.decideForOutbound(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "t", riskLevel = "read")),
            target = OutboundPdpTarget(50L, "mem-1")
        )

        // 不因查无状态而 DENY SUBJECT_DISABLED，走既有未注册拒绝路径
        assertEquals("DENY", out.resp.decision)
        assertEquals("TOOL_AUTHZ_NOT_GRANTED", out.resp.reasonCode)
    }

    // ---- 门禁 2：调用方令牌 jti 吊销 ----

    @Test
    fun `blacklisted caller jti is denied with TOKEN_REVOKED`() {
        setCallerJwt("client_id" to "trusted-broker")
        `when`(blacklistService.isBlacklisted("j")).thenReturn(true)

        val resp = service.decide(
            ProgrammaticDecisionReq(
                tool = ProgrammaticToolDescriptor(name = "t", riskLevel = "read"),
                context = ProgrammaticDecisionContext(callerJti = "j")
            )
        )

        assertEquals("DENY", resp.decision)
        assertEquals("TOKEN_REVOKED", resp.reasonCode)
    }

    @Test
    fun `jti blacklist outage fails closed`() {
        setCallerJwt("client_id" to "trusted-broker")
        `when`(blacklistService.isBlacklisted("j")).thenThrow(RuntimeException("redis down"))

        val resp = service.decide(
            ProgrammaticDecisionReq(
                tool = ProgrammaticToolDescriptor(name = "t", riskLevel = "read"),
                context = ProgrammaticDecisionContext(callerJti = "j")
            )
        )

        // 服务在位但抛异常 → DENY TOKEN_REVOKED（fail-closed）
        assertEquals("DENY", resp.decision)
        assertEquals("TOKEN_REVOKED", resp.reasonCode)
    }

    // ---- 门禁 3：调用方 API Key 实时状态 + 受限 PAT 角色裁切 ----

    @Test
    fun `revoked api key is denied with API_KEY_REVOKED`() {
        stubBrokerCaller()
        stubSubjectLoadout(membershipId = 101L)
        `when`(apiKeyService.getApiKeyLiveStatus("ak-1")).thenReturn(
            ApiKeyLiveStatus(active = false, roleScope = "custom", effectiveRoleIds = listOf("role-uuid-1"))
        )

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"),
                context = ProgrammaticDecisionContext(callerApiKeyUuid = "ak-1")
            )
        )

        assertEquals("DENY", resp.decision)
        assertEquals("API_KEY_REVOKED", resp.reasonCode)
        neverRuleQuery("crm_customer_read", 101L)
        verify(toolAuthzRepo, never()).resolveRoleIdsByUuids(1L, listOf("role-uuid-1"))
    }

    @Test
    fun `custom pat trims roles and permissions`() {
        // Review Focus 2：裁切必须同源——权限码与 findMatchingRules 的 roleIds
        // 都来自 PAT effective ∩ 主体角色 的交集，而不是 membership 全量角色。
        stubBrokerCaller()
        stubSubjectLoadout(membershipId = 101L)
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 101L)).thenReturn(setOf(11L, 12L))
        // membership 全量权限 trap：裁切生效时绝不允许被查询
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, 101L)).thenReturn(setOf("PERM_a", "PERM_b", "PERM_c"))
        `when`(toolAuthzRepo.resolveRoleIdsByUuids(1L, listOf("role-uuid-1"))).thenReturn(setOf(11L))
        `when`(toolAuthzRepo.findPermissionCodesByRoleIds(1L, setOf(11L))).thenReturn(listOf("PERM_crm_read"))
        `when`(
            toolAuthzRepo.findMatchingRules(1L, "crm_customer_read", null, 101L, setOf(11L), emptySet())
        ).thenReturn(listOf(OutboundToolAuthzRecord(effect = "ALLOW", outboundProviderCode = "acme")))
        stubToolFound("crm_customer_read")
        `when`(apiKeyService.getApiKeyLiveStatus("ak-1")).thenReturn(
            ApiKeyLiveStatus(active = true, roleScope = "custom", effectiveRoleIds = listOf("role-uuid-1"))
        )

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"),
                context = ProgrammaticDecisionContext(callerApiKeyUuid = "ak-1")
            )
        )

        assertEquals("ALLOW", resp.decision)
        // findMatchingRules 收到的 roleIds 必须是裁切后集合（ArgumentCaptor）
        val tenantCaptor = ArgumentCaptor.forClass(Long::class.java)
        val toolCaptor = ArgumentCaptor.forClass(String::class.java)
        @Suppress("UNCHECKED_CAST")
        val agentIdCaptor = ArgumentCaptor.forClass(Long::class.java) as ArgumentCaptor<Long?>
        val membershipCaptor = ArgumentCaptor.forClass(Long::class.java)
        @Suppress("UNCHECKED_CAST")
        val roleIdsCaptor = ArgumentCaptor.forClass(Set::class.java) as ArgumentCaptor<Set<Long>>
        @Suppress("UNCHECKED_CAST")
        val orgIdsCaptor = ArgumentCaptor.forClass(Set::class.java) as ArgumentCaptor<Set<Long>>
        verify(toolAuthzRepo).findMatchingRules(
            captureNonNull(tenantCaptor, 1L), captureNonNull(toolCaptor, "x"), agentIdCaptor.capture(),
            captureNonNull(membershipCaptor, 101L),
            captureNonNull(roleIdsCaptor, setOf(11L)), captureNonNull(orgIdsCaptor, emptySet())
        )
        assertEquals(1L, tenantCaptor.value)
        assertEquals("crm_customer_read", toolCaptor.value)
        assertEquals(101L, membershipCaptor.value)
        assertEquals(setOf(11L), roleIdsCaptor.value, "findMatchingRules 的 roleIds 必须来自裁切后集合")
        // 决策用的权限码同样只含裁切后角色派生码
        @Suppress("UNCHECKED_CAST")
        val authoritiesCaptor = ArgumentCaptor.forClass(Collection::class.java) as ArgumentCaptor<Collection<GrantedAuthority>>
        verify(toolAuthzService).evaluate(
            Mockito.eq(1L), Mockito.anyString(), captureNonNull(authoritiesCaptor, emptyList<GrantedAuthority>())
        )
        assertEquals(listOf("PERM_crm_read"), authoritiesCaptor.value.map { it.authority })
        // membership 全量权限查询绝不允许发生（同源裁切）
        verify(toolAuthzRepo, never()).findPermissionCodesByMembership(1L, 101L)
    }

    @Test
    fun `full pat keeps membership roles untouched`() {
        stubBrokerCaller()
        stubSubjectLoadout(membershipId = 101L)
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 101L)).thenReturn(setOf(11L, 12L))
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, 101L)).thenReturn(setOf("PERM_a", "PERM_b"))
        `when`(
            toolAuthzRepo.findMatchingRules(1L, "crm_customer_read", null, 101L, setOf(11L, 12L), emptySet())
        ).thenReturn(listOf(OutboundToolAuthzRecord(effect = "ALLOW", outboundProviderCode = "acme")))
        stubToolFound("crm_customer_read")
        // roleScope="full"：PAT 自带 effective 集合不参与裁切
        `when`(apiKeyService.getApiKeyLiveStatus("ak-1")).thenReturn(
            ApiKeyLiveStatus(active = true, roleScope = "full", effectiveRoleIds = listOf("role-uuid-9"))
        )

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"),
                context = ProgrammaticDecisionContext(callerApiKeyUuid = "ak-1")
            )
        )

        assertEquals("ALLOW", resp.decision)
        @Suppress("UNCHECKED_CAST")
        val authoritiesCaptor = ArgumentCaptor.forClass(Collection::class.java) as ArgumentCaptor<Collection<GrantedAuthority>>
        verify(toolAuthzService).evaluate(
            Mockito.eq(1L), Mockito.anyString(), captureNonNull(authoritiesCaptor, emptyList<GrantedAuthority>())
        )
        assertEquals(setOf("PERM_a", "PERM_b"), authoritiesCaptor.value.map { it.authority }.toSet())
        verify(toolAuthzRepo, never()).resolveRoleIdsByUuids(1L, listOf("role-uuid-9"))
        verify(toolAuthzRepo, never()).findPermissionCodesByRoleIds(1L, setOf(11L))
    }

    @Test
    fun `custom pat with system role keeps its permissions`() {
        // Fix round 1（IMPORTANT）：custom PAT 引用系统级角色（tenant_id=0，由
        // resolveRoleIdsByUuids 按 `tenant = ? OR tenant = 0` 解析为 id 777）时，
        // 其权限码必须进入裁切后的 userPerms——与 full PAT 同一角色不降权。
        // 注：本用例（mock 仓储）验证端到端裁切流；仓储层租户谓词形状由
        // OutboundToolAuthzRepositoryQueryShapeTest 钉死。
        stubBrokerCaller()
        stubSubjectLoadout(membershipId = 101L)
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, 101L)).thenReturn(setOf(11L, 777L))
        `when`(toolAuthzRepo.resolveRoleIdsByUuids(1L, listOf("role-uuid-sys"))).thenReturn(setOf(777L))
        `when`(toolAuthzRepo.findPermissionCodesByRoleIds(1L, setOf(777L))).thenReturn(listOf("PERM_sys_read"))
        `when`(
            toolAuthzRepo.findMatchingRules(1L, "crm_customer_read", null, 101L, setOf(777L), emptySet())
        ).thenReturn(listOf(OutboundToolAuthzRecord(effect = "ALLOW", outboundProviderCode = "acme")))
        stubToolFound("crm_customer_read")
        `when`(apiKeyService.getApiKeyLiveStatus("ak-1")).thenReturn(
            ApiKeyLiveStatus(active = true, roleScope = "custom", effectiveRoleIds = listOf("role-uuid-sys"))
        )

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"),
                context = ProgrammaticDecisionContext(callerApiKeyUuid = "ak-1")
            )
        )

        assertEquals("ALLOW", resp.decision)
        @Suppress("UNCHECKED_CAST")
        val authoritiesCaptor = ArgumentCaptor.forClass(Collection::class.java) as ArgumentCaptor<Collection<GrantedAuthority>>
        verify(toolAuthzService).evaluate(
            Mockito.eq(1L), Mockito.anyString(), captureNonNull(authoritiesCaptor, emptyList<GrantedAuthority>())
        )
        assertTrue(
            authoritiesCaptor.value.map { it.authority }.contains("PERM_sys_read"),
            "系统角色派生码必须在裁切后的权限集内"
        )
        @Suppress("UNCHECKED_CAST")
        val roleIdsCaptor = ArgumentCaptor.forClass(Set::class.java) as ArgumentCaptor<Set<Long>>
        @Suppress("UNCHECKED_CAST")
        val orgIdsCaptor = ArgumentCaptor.forClass(Set::class.java) as ArgumentCaptor<Set<Long>>
        verify(toolAuthzRepo).findMatchingRules(
            Mockito.eq(1L), Mockito.anyString(), Mockito.isNull(), Mockito.eq(101L),
            captureNonNull(roleIdsCaptor, setOf(777L)), captureNonNull(orgIdsCaptor, emptySet())
        )
        assertEquals(setOf(777L), roleIdsCaptor.value)
    }

    @Test
    fun `api key status lookup failure is denied`() {
        // Fix round 1（minor）：getApiKeyLiveStatus 抛异常与门禁 2 同构——fail-closed
        // 结构化 DENY API_KEY_REVOKED，不外溢 500。
        stubBrokerCaller()
        stubSubjectLoadout(membershipId = 101L)
        `when`(apiKeyService.getApiKeyLiveStatus("ak-1")).thenThrow(RuntimeException("authn down"))

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"),
                context = ProgrammaticDecisionContext(callerApiKeyUuid = "ak-1")
            )
        )

        assertEquals("DENY", resp.decision)
        assertEquals("API_KEY_REVOKED", resp.reasonCode)
        neverRuleQuery("crm_customer_read", 101L)
    }

    // ---- Task 8 复审 carried-pointer 回归 ----

    @Test
    fun `provider not allowed reason hides owning provider code`() {
        stubPepCaller(allowedCodes = """["acme"]""")
        `when`(toolProviderRepo.findProviderCodeByToolName(1L, "feishu_msg_send")).thenReturn("feishu")
        `when`(toolProviderRepo.findEnabledProviderCodeByToolName(1L, "feishu_msg_send")).thenReturn("feishu")
        stubSubjectLoadout(membershipId = 101L)

        val resp = service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "feishu_msg_send", riskLevel = "read")
            )
        )

        assertEquals("DENY", resp.decision)
        assertEquals("PROVIDER_NOT_ALLOWED", resp.reasonCode)
        // wire reason 不得向探测方泄露归属提供方 code，只保留工具名
        assertTrue(resp.reasonMessage!!.contains("feishu_msg_send"))
        assertFalse(resp.reasonMessage!!.contains("(feishu)"), "归属提供方 code 不得出现在 wire reason")
        assertTrue(resp.reasonMessage!!.trimEnd().endsWith("feishu_msg_send"))
    }

    @Test
    fun `missing tool provider directory fails closed for pep caller`() {
        val svcWithoutDirectory = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            toolProviderRepository = null,
            policyDecisionServiceProvider = null,
            approvalServiceProvider = null,
            tokenBlacklistServiceProvider = null,
            personalApiKeyServiceProvider = null
        )
        stubPepCaller()
        stubSubjectLoadout(membershipId = 101L)

        val resp = svcWithoutDirectory.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "feishu_msg_send", riskLevel = "read")
            )
        )

        // tool_pep_policy 调用方 + 提供方目录缺失 → fail-closed，绝不静默跳过探测守卫
        assertEquals("DENY", resp.decision)
        assertEquals("PROVIDER_NOT_ALLOWED", resp.reasonCode)
        neverRuleQuery("feishu_msg_send", 101L)
    }

    @Test
    fun `caller application is resolved once for both policies`() {
        stubBrokerCaller()
        stubSubjectLoadout(membershipId = 101L)
        `when`(toolAuthzRepo.findMatchingRules(1L, "dynamic_kb_query", null, 101L, emptySet(), emptySet()))
            .thenReturn(emptyList())
        stubToolNotFound("dynamic_kb_query")

        service.decide(
            ProgrammaticDecisionReq(
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "dynamic_kb_query", riskLevel = "read")
            )
        )

        // broker policy 与 tool_pep_policy 共用一次应用解析
        verify(agentRepo, times(1)).findBrokerApplicationByClientId("trusted-broker")
    }
}
