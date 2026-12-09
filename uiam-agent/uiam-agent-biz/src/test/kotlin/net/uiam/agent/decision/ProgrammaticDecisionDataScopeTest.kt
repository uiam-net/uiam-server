package net.uiam.agent.decision

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.agent.approval.service.MandateVerifyResult
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.service.ToolAuthorization
import net.uiam.agent.service.ToolAuthorizationService
import net.uiam.agent.toolprovider.ToolProviderRepository
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.service.AuditSubjectResolver
import net.uiam.audit.service.IAuditLogService
import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.enums.RemediationTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.domain.resp.DataScopeResult
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.service.IPolicyDecisionService
import net.uiam.core.context.RequestContext
import java.time.Instant

/**
 * Task 10：ALLOW 时 `obligations.data_scope` 归并 + 审计 `act_chain` 透传。
 *
 * 归并语义（UTIS v1 §4.5，消费端 `ToolObligations.fromWire` 已在解析）：
 * - 每个 ALLOW 出口（常规 ALLOW 与 mandate 核销 ALLOW）都发射归一化 `data_scope`
 *   （员工范围 ∩ Agent 委托上限；`deptIds` 已是组织 uuid 串——UUID-only）；
 * - 白名单交集为空 / 边界值非法 / 权限服务缺席或异常 → 整体 fail-closed 降 `self`；
 * - 层级档交出真子集 → `type="custom"` + 交集 `org_uuids`；
 * - `mask_fields` 并集（PDP + 工具 default_obligations）、`max_rows` 取最小（0 在场即 0）；
 * - 非 ALLOW（DENY / APPROVAL_REQUIRED / CONSENT_REQUIRED / BUDGET_EXCEEDED）不带 data_scope；
 * - 审计 `actChain` 优先透传 `context.caller_act_chain`（M2M 代查链），回落主体链；
 *   `requestBody` 追加 `caller_api_key=<uuid>`，绝不携带 token/secret。
 */
class ProgrammaticDecisionDataScopeTest {

    private val agentRepo = mock(AgentIdentityRepository::class.java)
    private val templateRepo = mock(AgentTemplateRepository::class.java)
    private val toolAuthzService = mock(ToolAuthorizationService::class.java)
    private val toolAuthzRepo = mock(OutboundToolAuthzRepository::class.java)
    private val toolProviderRepo = mock(ToolProviderRepository::class.java)
    private val permissionService = mock(IPermissionService::class.java)
    private val approvalService = mock(AgentActionApprovalService::class.java)
    private val auditLogService = mock(IAuditLogService::class.java)
    private val auditSubjectResolver = mock(AuditSubjectResolver::class.java)

    @Suppress("UNCHECKED_CAST")
    private val permissionProvider = mock(ObjectProvider::class.java) as ObjectProvider<IPermissionService>

    @Suppress("UNCHECKED_CAST")
    private val approvalProvider = mock(ObjectProvider::class.java) as ObjectProvider<AgentActionApprovalService>

    @Suppress("UNCHECKED_CAST")
    private val auditProvider = mock(ObjectProvider::class.java) as ObjectProvider<IAuditLogService>

    @Suppress("UNCHECKED_CAST")
    private val auditSubjectResolverProvider = mock(ObjectProvider::class.java) as ObjectProvider<AuditSubjectResolver>

    private lateinit var service: ProgrammaticDecisionService

    private fun <T> anyNonNull(fallback: T): T {
        Mockito.any<T>()
        return fallback
    }

    @BeforeEach
    fun setUp() {
        `when`(permissionProvider.ifAvailable).thenReturn(permissionService)
        `when`(approvalProvider.ifAvailable).thenReturn(approvalService)
        `when`(auditProvider.ifAvailable).thenReturn(auditLogService)
        `when`(auditSubjectResolverProvider.ifAvailable).thenReturn(auditSubjectResolver)
        `when`(auditSubjectResolver.resolve()).thenReturn(
            AuditSubjectResolver.ResolvedAuditSubject(
                subjectType = AuditSubjectResolver.SUBJECT_TYPE_USER,
                actorMembershipId = 101L,
                actorName = "alice",
                onBehalfOfId = null,
                onBehalfOfName = null,
                actChainJson = """[{"sub":"subject-chain"}]"""
            )
        )
        service = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            toolProviderRepository = toolProviderRepo,
            policyDecisionServiceProvider = null,
            approvalServiceProvider = approvalProvider,
            auditLogServiceProvider = auditProvider,
            auditSubjectResolverProvider = auditSubjectResolverProvider,
            permissionServiceProvider = permissionProvider
        )
        RequestContext.setTenantId(1L)
        RequestContext.setTenantCode("acme")
        `when`(toolAuthzRepo.resolveMembershipIdByUuid(1L, "mem-alice")).thenReturn(101L)
        `when`(toolAuthzRepo.findMembershipStatusByUuid(1L, "mem-alice")).thenReturn(1)
        // 主体身份 uuid（subject_identity_uuid 解析源）
        `when`(toolAuthzRepo.resolveIdentityUuidByMembershipId(101L)).thenReturn("id-alice")
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    /** 无 agent 的人类调用方 JWT（claims 由用例注入）。 */
    private fun setCallerJwt(vararg claims: Pair<String, Any>) {
        val builder = Jwt.withTokenValue("tok").header("alg", "RS256").subject("caller")
        claims.forEach { (k, v) -> builder.claim(k, v) }
        SecurityContextHolder.getContext().authentication =
            JwtAuthenticationToken(builder.issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).build())
    }

    private fun stubSubjectLoadout(membershipId: Long, agentId: Long? = null, toolName: String = "crm_customer_read") {
        `when`(toolAuthzRepo.findPermissionCodesByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findRoleIdsByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findOrgIdsByMembership(1L, membershipId)).thenReturn(emptySet())
        `when`(toolAuthzRepo.findMatchingRules(1L, toolName, agentId, membershipId, emptySet(), emptySet()))
            .thenReturn(emptyList())
    }

    private fun stubToolFound(toolName: String) {
        // 纯 raw 值桩（authorities 恒为空集映射出的空 list）——避开 Mockito 泛型
        // eq(T) 在 Kotlin 下的 null 返回坑（照 ToolPepTest 的既有意图）
        `when`(toolAuthzService.evaluate(1L, toolName, emptyList()))
            .thenReturn(ToolAuthorization.Allowed(AgentToolEntity(id = 1L, tenantId = 1L, name = toolName, status = 1)))
    }

    private fun stubAgent(boundaryOverride: String? = null, autonomy: String = "L2_BOUNDED") {
        `when`(agentRepo.findByUuid("ag-1")).thenReturn(
            AgentIdentityEntity(
                id = 10L,
                uuid = "ag-1",
                tenantId = 1L,
                membershipId = 500L,
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE,
                autonomyLevel = autonomy,
                boundaryOverride = boundaryOverride
            )
        )
    }

    private fun stubDeptAndSub() {
        `when`(permissionService.getUserDataScope(101L)).thenReturn(
            DataScopeResult(type = DataScopeEnum.DEPT_AND_SUB, deptIds = listOf("o1", "o2"))
        )
    }

    @Suppress("UNCHECKED_CAST")
    private fun dataScopeOf(resp: ProgrammaticDecisionResp): Map<String, Any?>? =
        resp.obligations?.get("data_scope") as? Map<String, Any?>

    // ---- 1. 常规 ALLOW 出口：归一化 data_scope（org_uuids 为 uuid 串） ----

    @Test
    fun `allow emits normalized data scope with org uuids`() {
        setCallerJwt("membership_id" to 101L, "user_id" to 101L, "membership_uuid" to "mem-alice")
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()

        val resp = service.decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"))
        )

        assertTrue(resp.allowed)
        assertEquals(
            mapOf(
                "type" to "dept_and_sub",
                "subject_membership_uuid" to "mem-alice",
                "subject_identity_uuid" to "id-alice",
                "org_uuids" to listOf("o1", "o2")
            ),
            dataScopeOf(resp)
        )
    }

    // ---- 1b. Fix round 1：集合档必须带非空 org_uuids，否则 fail-closed 降 self ----

    private fun stubAllScope() {
        `when`(permissionService.getUserDataScope(101L)).thenReturn(DataScopeResult(type = DataScopeEnum.ALL))
    }

    private fun stubEmptyDeptAndSub() {
        `when`(permissionService.getUserDataScope(101L)).thenReturn(
            DataScopeResult(type = DataScopeEnum.DEPT_AND_SUB, deptIds = emptyList())
        )
    }

    @Test
    fun `employee all scope capped to dept and sub degrades to self`() {
        // 员工 ALL × 上限 dept_and_sub（无白名单）：集合档无组织集 → 绝不允许发射
        // type=dept_and_sub 且缺 org_uuids（PEP 会按「无部门过滤」执行，宽于上限）
        stubAgent(boundaryOverride = """{"max_data_scope":"dept_and_sub"}""")
        stubSubjectLoadout(membershipId = 101L, agentId = 10L)
        stubToolFound("crm_customer_read")
        stubAllScope()

        val resp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read")
            )
        )

        assertTrue(resp.allowed)
        assertEquals("self", dataScopeOf(resp)?.get("type"))
        assertFalse(dataScopeOf(resp)!!.containsKey("org_uuids"))
    }

    @Test
    fun `employee all scope capped to dept only degrades to self`() {
        stubAgent(boundaryOverride = """{"max_data_scope":"dept_only"}""")
        stubSubjectLoadout(membershipId = 101L, agentId = 10L)
        stubToolFound("crm_customer_read")
        stubAllScope()

        val resp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read")
            )
        )

        assertTrue(resp.allowed)
        assertEquals("self", dataScopeOf(resp)?.get("type"))
        assertFalse(dataScopeOf(resp)!!.containsKey("org_uuids"))
    }

    @Test
    fun `set bearing scope with empty org set degrades to self`() {
        // 异常范围（DEPT_AND_SUB 但 deptIds 为空）× 无上限：集合档缺组织集 → self
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        stubEmptyDeptAndSub()

        val resp = service.decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"))
        )

        assertTrue(resp.allowed)
        assertEquals("self", dataScopeOf(resp)?.get("type"))
        assertFalse(dataScopeOf(resp)!!.containsKey("org_uuids"))
    }

    @Test
    fun `set bearing scope with empty org set and whitelist degrades to self`() {
        // 集合档缺组织集时白名单不得把它升格为 custom+白名单（custom 只允许来自
        // base=all 的白名单或真子集交集）
        stubAgent(boundaryOverride = """{"allowed_org_uuids":["o2"]}""")
        stubSubjectLoadout(membershipId = 101L, agentId = 10L)
        stubToolFound("crm_customer_read")
        stubEmptyDeptAndSub()

        val resp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read")
            )
        )

        assertTrue(resp.allowed)
        assertEquals("self", dataScopeOf(resp)?.get("type"))
        assertFalse(dataScopeOf(resp)!!.containsKey("org_uuids"), "fail-closed self 不得携带 org_uuids")
    }

    // ---- 1c. Fix round 1：subject uuid 不可解析时 emit self（绝不丢整个 data_scope） ----

    @Test
    fun `unresolvable identity uuid emits self with membership uuid`() {
        // 无 membership_uuid claim → membership uuid 走在册反查；identity uuid 查无
        setCallerJwt("membership_id" to 101L, "user_id" to 101L)
        `when`(toolAuthzRepo.resolveSubjectUuid("USER", 101L)).thenReturn("mem-alice")
        `when`(toolAuthzRepo.resolveIdentityUuidByMembershipId(101L)).thenReturn(null)
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()

        val resp = service.decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"))
        )

        assertTrue(resp.allowed)
        val dataScope = dataScopeOf(resp)
        assertEquals("self", dataScope?.get("type"))
        assertEquals("mem-alice", dataScope?.get("subject_membership_uuid"))
        assertFalse(dataScope!!.containsKey("subject_identity_uuid"), "未解析的 uuid 键不得出现")
        assertFalse(dataScope.containsKey("org_uuids"))
    }

    @Test
    fun `unresolvable membership uuid emits self with identity uuid`() {
        setCallerJwt("membership_id" to 101L, "user_id" to 101L)
        `when`(toolAuthzRepo.resolveSubjectUuid("USER", 101L)).thenReturn(null)
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()

        val resp = service.decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"))
        )

        assertTrue(resp.allowed)
        val dataScope = dataScopeOf(resp)
        assertEquals("self", dataScope?.get("type"))
        assertEquals("id-alice", dataScope?.get("subject_identity_uuid"))
        assertFalse(dataScope!!.containsKey("subject_membership_uuid"))
        assertFalse(dataScope.containsKey("org_uuids"))
    }

    @Test
    fun `neither subject uuid resolvable emits bare self`() {
        setCallerJwt("membership_id" to 101L, "user_id" to 101L)
        `when`(toolAuthzRepo.resolveSubjectUuid("USER", 101L)).thenReturn(null)
        `when`(toolAuthzRepo.resolveIdentityUuidByMembershipId(101L)).thenReturn(null)
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()

        val resp = service.decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"))
        )

        assertTrue(resp.allowed)
        assertEquals(mapOf("type" to "self"), dataScopeOf(resp))
    }

    // ---- 2. Agent 委托上限：白名单交集为空 → 整体 fail-closed 降 self ----

    @Test
    fun `agent boundary cap tightens scope to self on empty intersection`() {
        stubAgent(boundaryOverride = """{"allowed_org_uuids":["o9"]}""")
        stubSubjectLoadout(membershipId = 101L, agentId = 10L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()

        val resp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read")
            )
        )

        assertTrue(resp.allowed)
        val dataScope = dataScopeOf(resp)
        assertEquals("self", dataScope?.get("type"))
        assertFalse(dataScope!!.containsKey("org_uuids"), "降级 self 不得携带 org_uuids")
        assertEquals("mem-alice", dataScope["subject_membership_uuid"])
        assertEquals("id-alice", dataScope["subject_identity_uuid"])
    }

    // ---- 3. Agent 委托上限：真子集交集 → custom + 交集 org_uuids ----

    @Test
    fun `agent boundary produces custom type on partial intersection`() {
        stubAgent(boundaryOverride = """{"allowed_org_uuids":["o2"]}""")
        stubSubjectLoadout(membershipId = 101L, agentId = 10L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()

        val resp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read")
            )
        )

        assertTrue(resp.allowed)
        val dataScope = dataScopeOf(resp)
        assertEquals("custom", dataScope?.get("type"))
        assertEquals(listOf("o2"), dataScope?.get("org_uuids"))
    }

    // ---- 4. mask_fields 并集 + max_rows 最小 ----

    @Test
    fun `mask fields union and max rows min`() {
        setCallerJwt("membership_id" to 101L, "user_id" to 101L, "membership_uuid" to "mem-alice")
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        // 权限服务缺席（无 bean）→ data_scope 降 self，不影响 mask_fields / max_rows 归并
        `when`(permissionProvider.ifAvailable).thenReturn(null)

        val pdp = mock(IPolicyDecisionService::class.java)
        @Suppress("UNCHECKED_CAST")
        val pdpProvider = mock(ObjectProvider::class.java) as ObjectProvider<IPolicyDecisionService>
        `when`(pdpProvider.ifAvailable).thenReturn(pdp)
        `when`(
            pdp.decide(anyNonNull(AuthorizationRequest(1L, null, SubjectDescriptor(0L), "", ResourceDescriptor("agent_tool"))))
        ).thenReturn(
            AuthorizationDecision(
                value = AuthorizationDecision.DecisionValue.PERMIT,
                remediation = RemediationTypeEnum.ALLOW,
                obligations = mapOf(
                    "mask_fields" to listOf("a"),
                    "max_rows" to 10,
                    "audit_level" to "detailed"
                )
            )
        )
        val pdpBacked = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            toolProviderRepository = toolProviderRepo,
            policyDecisionServiceProvider = pdpProvider,
            approvalServiceProvider = approvalProvider,
            auditLogServiceProvider = auditProvider,
            auditSubjectResolverProvider = auditSubjectResolverProvider,
            permissionServiceProvider = permissionProvider
        )
        // 工具 default_obligations（manifest 同步写入）
        `when`(toolProviderRepo.findToolDefaultObligations(1L, "crm_customer_read"))
            .thenReturn(mapOf("mask_fields" to listOf("b"), "max_rows" to 5))

        val resp = pdpBacked.decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"))
        )

        assertTrue(resp.allowed)
        assertEquals(listOf("a", "b"), resp.obligations?.get("mask_fields"))
        assertEquals(5, resp.obligations?.get("max_rows"))
        // PDP 未知义务键保留
        assertEquals("detailed", resp.obligations?.get("audit_level"))
        // 权限服务缺席 → data_scope 兜底 self
        assertEquals("self", dataScopeOf(resp)?.get("type"))
    }

    // ---- 5. 权限服务异常 → self 兜底，ALLOW 不外溢 500 ----

    @Test
    fun `permission service failure degrades to self`() {
        setCallerJwt("membership_id" to 101L, "user_id" to 101L, "membership_uuid" to "mem-alice")
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        `when`(permissionService.getUserDataScope(101L)).thenThrow(RuntimeException("authz down"))

        val resp = service.decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"))
        )

        assertTrue(resp.allowed, "权限服务异常不得把 ALLOW 变成 500")
        assertEquals("self", dataScopeOf(resp)?.get("type"))
        assertFalse(dataScopeOf(resp)!!.containsKey("org_uuids"))
    }

    // ---- 6. 审计 act_chain 透传 + caller_api_key ----

    @Test
    fun `finish audit keeps caller act chain`() {
        setCallerJwt("membership_id" to 101L, "user_id" to 101L, "membership_uuid" to "mem-alice")
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()

        val resp = service.decide(
            ProgrammaticDecisionReq(
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"),
                context = ProgrammaticDecisionContext(
                    callerActChain = """[{"sub":"a"}]""",
                    callerApiKeyUuid = "ak-9"
                )
            )
        )

        assertTrue(resp.allowed)
        val captor = ArgumentCaptor.forClass(AuditLogEntity::class.java)
        verify(auditLogService).saveAsync(captor.capture() ?: AuditLogEntity())
        // M2M 代查链优先于主体自身链
        assertEquals("""[{"sub":"a"}]""", captor.value.actChain)
        assertTrue(captor.value.requestBody!!.contains("caller_api_key=ak-9"))
        // 绝不携带 token / secret
        assertFalse(captor.value.requestBody!!.contains("tok"))
    }

    @Test
    fun `audit falls back to subject act chain when caller chain absent`() {
        setCallerJwt("membership_id" to 101L, "user_id" to 101L, "membership_uuid" to "mem-alice")
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()

        service.decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"))
        )

        val captor = ArgumentCaptor.forClass(AuditLogEntity::class.java)
        verify(auditLogService).saveAsync(captor.capture() ?: AuditLogEntity())
        assertEquals("""[{"sub":"subject-chain"}]""", captor.value.actChain)
        assertNull(
            captor.value.requestBody!!.split(";").firstOrNull { it.startsWith("caller_api_key=") },
            "无 caller_api_key 时不得发射该项"
        )
    }

    // ---- 7. mandate 核销 ALLOW 出口同样发射 data_scope ----

    @Test
    fun `mandate consumption allow also carries data scope`() {
        stubAgent(boundaryOverride = """{"allowed_org_uuids":["o2"]}""", autonomy = "L1_SUPERVISED")
        stubSubjectLoadout(membershipId = 101L, agentId = 10L, toolName = "crm_refund")
        stubToolFound("crm_refund")
        stubDeptAndSub()
        `when`(approvalService.verifyAndConsumeMandate(1L, "m-tok", "crm_refund", null))
            .thenReturn(MandateVerifyResult.VALID_CONSUMED)

        val resp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_refund", riskLevel = "write"),
                mandateToken = "m-tok"
            )
        )

        assertEquals("ALLOW", resp.decision)
        val dataScope = dataScopeOf(resp)
        assertEquals("custom", dataScope?.get("type"))
        assertEquals(listOf("o2"), dataScope?.get("org_uuids"))
    }

    // ---- 8. 工具 default_obligations 防御解析（畸形 JSON 视为缺席） ----

    @Test
    fun `malformed tool default obligations parse defensively`() {
        assertNull(ToolProviderRepository.parseDefaultObligations(null))
        assertNull(ToolProviderRepository.parseDefaultObligations(""))
        assertNull(ToolProviderRepository.parseDefaultObligations("not-json{{{"))
        assertNull(ToolProviderRepository.parseDefaultObligations("""["bare-array"]"""))
        assertEquals(
            mapOf("mask_fields" to listOf("phone"), "max_rows" to 50),
            ToolProviderRepository.parseDefaultObligations("""{"mask_fields":["phone"],"max_rows":50}""")
        )
    }

    // ---- 9. PDP 已下发 data_scope：更严者胜 / 交集真子集 → custom ----

    private fun pdpBackedServiceWith(pdp: IPolicyDecisionService): ProgrammaticDecisionService {
        @Suppress("UNCHECKED_CAST")
        val pdpProvider = mock(ObjectProvider::class.java) as ObjectProvider<IPolicyDecisionService>
        `when`(pdpProvider.ifAvailable).thenReturn(pdp)
        return ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            toolProviderRepository = toolProviderRepo,
            policyDecisionServiceProvider = pdpProvider,
            approvalServiceProvider = approvalProvider,
            auditLogServiceProvider = auditProvider,
            auditSubjectResolverProvider = auditSubjectResolverProvider,
            permissionServiceProvider = permissionProvider
        )
    }

    @Test
    fun `pdp issued data scope is tightened to stricter computed scope`() {
        setCallerJwt("membership_id" to 101L, "user_id" to 101L, "membership_uuid" to "mem-alice")
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()
        val pdp = mock(IPolicyDecisionService::class.java)
        `when`(
            pdp.decide(anyNonNull(AuthorizationRequest(1L, null, SubjectDescriptor(0L), "", ResourceDescriptor("agent_tool"))))
        ).thenReturn(
            AuthorizationDecision(
                value = AuthorizationDecision.DecisionValue.PERMIT,
                remediation = RemediationTypeEnum.ALLOW,
                obligations = mapOf("data_scope" to mapOf("type" to "all"))
            )
        )
        val resp = pdpBackedServiceWith(pdp).decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"))
        )

        assertTrue(resp.allowed)
        // PDP 发 all + 计算值 dept_and_sub → 更严者 dept_and_sub（含计算侧 subject uuids）
        assertEquals(
            mapOf(
                "type" to "dept_and_sub",
                "subject_membership_uuid" to "mem-alice",
                "subject_identity_uuid" to "id-alice",
                "org_uuids" to listOf("o1", "o2")
            ),
            dataScopeOf(resp)
        )
    }

    @Test
    fun `pdp issued data scope intersection narrows to custom`() {
        setCallerJwt("membership_id" to 101L, "user_id" to 101L, "membership_uuid" to "mem-alice")
        stubSubjectLoadout(membershipId = 101L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()
        val pdp = mock(IPolicyDecisionService::class.java)
        `when`(
            pdp.decide(anyNonNull(AuthorizationRequest(1L, null, SubjectDescriptor(0L), "", ResourceDescriptor("agent_tool"))))
        ).thenReturn(
            AuthorizationDecision(
                value = AuthorizationDecision.DecisionValue.PERMIT,
                remediation = RemediationTypeEnum.ALLOW,
                obligations = mapOf("data_scope" to mapOf("type" to "dept_and_sub", "org_uuids" to listOf("o2")))
            )
        )
        val resp = pdpBackedServiceWith(pdp).decide(
            ProgrammaticDecisionReq(tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"))
        )

        assertTrue(resp.allowed)
        assertEquals("custom", dataScopeOf(resp)?.get("type"))
        assertEquals(listOf("o2"), dataScopeOf(resp)?.get("org_uuids"))
    }

    // ---- 10. 非 ALLOW 结果不携带 data_scope ----

    @Test
    fun `non allow outcomes carry no data scope`() {
        stubAgent(boundaryOverride = null, autonomy = "L1_SUPERVISED")
        stubSubjectLoadout(membershipId = 101L, agentId = 10L)
        stubToolFound("crm_customer_read")
        stubDeptAndSub()

        val resp = service.decide(
            ProgrammaticDecisionReq(
                agentUuid = "ag-1",
                subjectMembershipUuid = "mem-alice",
                tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "write")
            )
        )

        // L1 + write 未携带 mandate → APPROVAL_REQUIRED；obligations 不得带 data_scope
        assertEquals("APPROVAL_REQUIRED", resp.decision)
        assertFalse(resp.allowed)
        val dataScope = dataScopeOf(resp)
        assertTrue(dataScope == null || dataScope.isEmpty(), "非 ALLOW 结果不得携带 data_scope")
    }
}
