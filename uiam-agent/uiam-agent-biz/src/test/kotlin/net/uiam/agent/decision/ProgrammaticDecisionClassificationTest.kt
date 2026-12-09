package net.uiam.agent.decision

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.agent.approval.service.AgentActionApprovalService
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.entity.AgentTemplateEntity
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
 * TEMPLATE_BOUNDARY 2b：`max_data_classification` 检查的 fail-closed 语义。
 *
 * 密级秩 PUBLIC(0) < INTERNAL(1) < CONFIDENTIAL(2) < RESTRICTED(3)；cap（允许上限）
 * 与请求密级任一未知/损坏时都不得放大访问面：
 * - 损坏的 cap 在「只严不宽」归并里按最严合法档（PUBLIC）收紧，不得被另一侧合法档冲宽；
 * - 单侧 raw boundary 上的未知 cap 不得退化成「未设上限」——带密级的请求一律拒绝；
 * - 空白/缺席 cap 仍是「无上限」（既有语义，不在本组断言内）。
 */
class ProgrammaticDecisionClassificationTest {

    private val agentRepo = mock(AgentIdentityRepository::class.java)
    private val templateRepo = mock(AgentTemplateRepository::class.java)
    private val toolAuthzService = mock(ToolAuthorizationService::class.java)
    private val toolAuthzRepo = mock(OutboundToolAuthzRepository::class.java)
    private val toolProviderRepo = mock(ToolProviderRepository::class.java)
    private val approvalService = mock(AgentActionApprovalService::class.java)

    @Suppress("UNCHECKED_CAST")
    private val approvalProvider = mock(ObjectProvider::class.java) as ObjectProvider<AgentActionApprovalService>

    private lateinit var service: ProgrammaticDecisionService

    @BeforeEach
    fun setUp() {
        `when`(approvalProvider.ifAvailable).thenReturn(approvalService)
        service = ProgrammaticDecisionService(
            agentIdentityRepository = agentRepo,
            agentTemplateRepository = templateRepo,
            toolAuthorizationService = toolAuthzService,
            toolAuthzRepository = toolAuthzRepo,
            toolProviderRepository = toolProviderRepo,
            policyDecisionServiceProvider = null,
            approvalServiceProvider = approvalProvider
        )
        RequestContext.setTenantId(1L)
        RequestContext.setTenantCode("acme")
        // 纯 raw 值桩（authorities 恒为空集映射出的空 list）——避开 Mockito 泛型
        // eq(T) 在 Kotlin 下的 null 返回坑（照 DataScopeTest 的既有意图）
        `when`(toolAuthzService.evaluate(1L, "crm_customer_read", emptyList()))
            .thenReturn(ToolAuthorization.Allowed(AgentToolEntity(id = 1L, tenantId = 1L, name = "crm_customer_read", status = 1)))
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    /** 匿名 M2M 形态调用方 + agent 路径（2b 检查仅在 agent 路径执行）。 */
    private fun setAnonymousM2mCaller() {
        val builder = Jwt.withTokenValue("tok").header("alg", "RS256").subject("svc")
        SecurityContextHolder.getContext().authentication =
            JwtAuthenticationToken(builder.issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).build())
    }

    private fun stubAgent(boundaryOverride: String?) {
        `when`(agentRepo.findByUuid("ag-1")).thenReturn(
            AgentIdentityEntity(
                id = 10L,
                uuid = "ag-1",
                tenantId = 1L,
                membershipId = 500L,
                templateId = 1L,
                lifecycleStatus = AgentIdentityEntity.LIFECYCLE_ACTIVE,
                autonomyLevel = "L2_BOUNDED",
                boundaryOverride = boundaryOverride
            )
        )
    }

    private fun stubTemplate(boundary: String?) {
        `when`(templateRepo.findById(1L)).thenReturn(
            AgentTemplateEntity(id = 1L, tenantId = 0L, code = "tpl", boundary = boundary)
        )
    }

    private fun decide(classification: String?): ProgrammaticDecisionResp = service.decide(
        ProgrammaticDecisionReq(
            agentUuid = "ag-1",
            tool = ProgrammaticToolDescriptor(name = "crm_customer_read", riskLevel = "read"),
            resource = ProgrammaticResourceDescriptor(type = "agent_tool", classification = classification)
        )
    )

    @Test
    fun `unknown cap value does not become uncapped`() {
        // 单侧 raw boundary 上的未知 cap：不得映射成「最宽档」，带密级请求一律 DENY
        stubAgent(boundaryOverride = """{"max_data_classification":"TOPSECRET"}""")
        stubTemplate(null)
        setAnonymousM2mCaller()

        val resp = decide(classification = "PUBLIC")

        assertFalse(resp.allowed, "未知 cap 不得让带密级请求放行（fail-closed）")
        assertEquals("DENY", resp.decision)
        assertEquals("DATA_CLASSIFICATION_EXCEEDED", resp.reasonCode)
    }

    @Test
    fun `illegal template cap is not widened by a legal override cap`() {
        // 归并：模板 cap 损坏 + 实例 cap 合法 → 不得取实例侧（更宽），按最严合法档收紧
        stubAgent(boundaryOverride = """{"max_data_classification":"RESTRICTED"}""")
        stubTemplate(boundary = """{"max_data_classification":"TOPSECRET"}""")
        setAnonymousM2mCaller()

        val resp = decide(classification = "RESTRICTED")

        assertFalse(resp.allowed, "损坏的模板 cap 不得被合法实例 cap 冲宽")
        assertEquals("DENY", resp.decision)
        assertEquals("DATA_CLASSIFICATION_EXCEEDED", resp.reasonCode)
    }

    @Test
    fun `unknown request classification stays denied against a known cap`() {
        // 既有行为（reqRank ?: Int.MAX_VALUE）：未知请求密级对已知 cap 一律 DENY
        stubAgent(boundaryOverride = """{"max_data_classification":"INTERNAL"}""")
        stubTemplate(null)
        setAnonymousM2mCaller()

        val resp = decide(classification = "WEIRD")

        assertFalse(resp.allowed)
        assertEquals("DATA_CLASSIFICATION_EXCEEDED", resp.reasonCode)
    }

    @Test
    fun `known cap still allows lower classifications`() {
        // 防过收紧守卫：合法 cap 语义不变（INTERNAL cap 放行 PUBLIC 请求）
        stubAgent(boundaryOverride = """{"max_data_classification":"INTERNAL"}""")
        stubTemplate(null)
        setAnonymousM2mCaller()

        val resp = decide(classification = "PUBLIC")

        assertTrue(resp.allowed, "合法 cap 的既有放行语义不得被破坏")
        assertEquals("ALLOW", resp.decision)
    }
}
