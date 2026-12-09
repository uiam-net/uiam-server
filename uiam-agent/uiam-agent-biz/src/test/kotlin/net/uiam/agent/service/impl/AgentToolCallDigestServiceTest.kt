package net.uiam.agent.service.impl

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.service.IAuditLogService
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime
import java.time.OffsetDateTime

/**
 * Agent 工具调用解读服务单测（纯 Mockito，不连库、不打真实 LLM）。
 *
 * 覆盖：AI 开关门禁、租户归属校验、窗口天数钳制、聚合装配
 * （成功/失败/高频工具/最近调用）、截断标记、clientId 解析回退、
 * 失败重试一次后放弃、prompt 事实。
 */
class AgentToolCallDigestServiceTest {

    private val agentIdentityRepository: AgentIdentityRepository = mock(AgentIdentityRepository::class.java)
    private val applicationAdminService: IApplicationAdminService = mock(IApplicationAdminService::class.java)
    private val auditLogService: IAuditLogService = mock(IAuditLogService::class.java)
    private val llmChatClient: LlmChatClient = mock(LlmChatClient::class.java)

    private val props = LlmProperties(enabled = true, apiKey = "test-key")
    private val service = AgentToolCallDigestService(
        agentIdentityRepository = agentIdentityRepository,
        applicationAdminService = applicationAdminService,
        auditLogService = auditLogService,
        llmChatClient = llmChatClient,
        llmProperties = props
    )

    private val validLlmJson =
        """{"digest":"销售助手主要调用搜索与读取工具，存在 1 次失败。","risk_items":["关注 1 次失败调用的错误原因"]}"""

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(100L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // Mockito 5 any()/capture() 对引用类型返回 null —— 非空参数位置 elvis/专用匹配器占位
    private fun anyRequest(): LlmChatRequest = Mockito.any() ?: LlmChatRequest(system = "", user = "")

    private fun stubAuditPage(total: Long, vararg rows: AuditLogEntity) {
        `when`(
            auditLogService.queryPageByFilter(
                org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.anyCollection(),
                org.mockito.ArgumentMatchers.eq(1),
                org.mockito.ArgumentMatchers.eq(AgentToolCallDigestService.MAX_CONSIDERED)
            )
        ).thenReturn(PageResult.of(rows.toList(), total, 1L, AgentToolCallDigestService.MAX_CONSIDERED.toLong()))
    }

    private fun stubAgent(applicationId: Long? = 77L) {
        `when`(agentIdentityRepository.findByUuid("ag-uuid"))
            .thenReturn(AgentIdentityEntity(id = 5L, uuid = "ag-uuid", tenantId = 100L, applicationId = applicationId, displayName = "销售助手"))
    }

    private fun stubApp(code: String?) {
        `when`(applicationAdminService.getApplication("77")).thenReturn(
            ApplicationResp(
                id = "app-uuid",
                internalId = 77L,
                code = code ?: "",
                name = "销售助手应用",
                description = null,
                appType = "SERVICE",
                protocol = "OIDC",
                clientId = code ?: "",
                redirectUris = emptyList(),
                grantTypes = listOf("client_credentials"),
                scopes = listOf("openid"),
                tokenEndpointAuthMethod = "client_secret_post",
                status = "ACTIVE",
                logoUrl = null,
                homeUrl = null,
                privacyUrl = null,
                termsUrl = null,
                approvalNotes = null,
                createdAt = OffsetDateTime.now(),
                updatedAt = OffsetDateTime.now()
            )
        )
    }

    private fun toolCall(tool: String, result: String, at: String) = AuditLogEntity(
        uuid = "log-$tool-$result-$at",
        action = "TOOL_CALL",
        module = "mcp",
        description = "MCP 工具调用: $tool",
        targetName = tool,
        result = result,
        errorMessage = if (result == "FAILURE") "工具超时" else null,
        duration = 120L,
        createdAt = LocalDateTime.parse(at)
    )

    @Test
    fun `digest aggregates deterministic facts and llm narrative`() {
        stubAgent()
        stubApp("agent-sales")
        stubAuditPage(
            3L,
            toolCall("search", "SUCCESS", "2026-09-10T09:00:00"),
            toolCall("search", "SUCCESS", "2026-09-10T08:00:00"),
            toolCall("read", "FAILURE", "2026-09-10T07:00:00")
        )
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))

        val resp = service.digest("ag-uuid", null)

        assertEquals("ag-uuid", resp.agentId)
        assertEquals("销售助手", resp.agentName)
        assertEquals("agent-sales", resp.clientId)
        assertEquals(7, resp.windowDays)
        assertEquals(3L, resp.totalCalls)
        assertEquals(3, resp.consideredCount)
        assertFalse(resp.truncated)
        assertEquals(2, resp.successCount)
        assertEquals(1, resp.failureCount)
        assertEquals("search", resp.topTools[0].tool)
        assertEquals(2, resp.topTools[0].count)
        assertEquals(3, resp.recentCalls.size)
        assertEquals("工具超时", resp.recentCalls[2].errorMessage)
        assertTrue(resp.digest.contains("搜索"))
        assertEquals(1, resp.riskItems.size)
        assertEquals(AgentToolCallDigestService.STATUS_GENERATED, resp.status)
        assertTrue(resp.disclaimer.contains("AI"))
    }

    @Test
    fun `disabled llm throws ai not configured without calling anything`() {
        val disabled = AgentToolCallDigestService(
            agentIdentityRepository = agentIdentityRepository,
            applicationAdminService = applicationAdminService,
            auditLogService = auditLogService,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = false, apiKey = "test-key")
        )

        val ex = assertThrows(ProblemException::class.java) { disabled.digest("ag-uuid", null) }

        assertTrue(ex.message?.contains("AI 生成未启用") == true)
        verifyNoInteractions(llmChatClient)
        verifyNoInteractions(auditLogService)
    }

    @Test
    fun `agent must exist within tenant`() {
        `when`(agentIdentityRepository.findByUuid("ag-uuid")).thenReturn(null)

        assertThrows(ProblemException::class.java) { service.digest("ag-uuid", null) }

        verify(auditLogService, times(0)).queryPageByFilter(
            org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.anyCollection(), org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.anyInt()
        )
    }

    @Test
    fun `window days clamped to bounds`() {
        stubAgent()
        stubApp("agent-sales")
        stubAuditPage(0L)
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))

        assertEquals(1, service.digest("ag-uuid", 0).windowDays)
        assertEquals(90, service.digest("ag-uuid", 200).windowDays)
    }

    @Test
    fun `total beyond considered cap marks truncated`() {
        stubAgent()
        stubApp("agent-sales")
        stubAuditPage(250L, toolCall("search", "SUCCESS", "2026-09-10T09:00:00"))
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))

        val resp = service.digest("ag-uuid", null)

        assertTrue(resp.truncated)
        assertEquals(1, resp.consideredCount)
        assertEquals(250L, resp.totalCalls)
    }

    @Test
    fun `app lookup miss falls back to display name as client id`() {
        stubAgent(applicationId = 77L)
        `when`(applicationAdminService.getApplication("77")).thenReturn(null)
        stubAuditPage(0L)
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))

        val resp = service.digest("ag-uuid", null)

        assertEquals("销售助手", resp.clientId)
    }

    @Test
    fun `prompt carries agent facts and whitelist narrative rules`() {
        stubAgent()
        stubApp("agent-sales")
        stubAuditPage(1L, toolCall("search", "SUCCESS", "2026-09-10T09:00:00"))
        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        `when`(llmChatClient.complete(captor.capture() ?: LlmChatRequest(system = "", user = "")))
            .thenReturn(LlmChatResponse(validLlmJson))

        service.digest("ag-uuid", 14)

        val request = captor.value
        assertTrue(request.user.contains("agent-sales"))
        assertTrue(request.user.contains("销售助手"))
        assertTrue(request.user.contains("search"))
        assertTrue(request.system.contains("只引用给定统计数字"))
        assertEquals(14, service.digest("ag-uuid", 14).windowDays)
    }

    @Test
    fun `retries once then gives up`() {
        stubAgent()
        stubApp("agent-sales")
        stubAuditPage(0L)
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenThrow(RuntimeException("上游仍超时"))

        val ex = assertThrows(ProblemException::class.java) { service.digest("ag-uuid", null) }

        assertTrue(ex.message?.contains("Agent 工具调用解读生成失败") == true)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `retries once then succeeds`() {
        stubAgent()
        stubApp("agent-sales")
        stubAuditPage(0L)
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenReturn(LlmChatResponse(validLlmJson))

        val resp = service.digest("ag-uuid", null)

        assertEquals(AgentToolCallDigestService.STATUS_GENERATED, resp.status)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }
}
