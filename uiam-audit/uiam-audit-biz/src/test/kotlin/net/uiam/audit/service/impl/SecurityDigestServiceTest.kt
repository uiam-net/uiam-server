package net.uiam.audit.service.impl

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.audit.domain.entity.SecurityAlertEntity
import net.uiam.audit.repository.SecurityAlertRepository
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * 安全摘要服务单测（纯 Mockito，不连库、不打真实 LLM）。
 *
 * 覆盖：AI 开关门禁、窗口天数钳制、聚合装配、prompt 事实、
 * 失败重试一次后放弃、计数与叙述同源。
 */
class SecurityDigestServiceTest {

    private val alertRepository: SecurityAlertRepository = mock(SecurityAlertRepository::class.java)
    private val loginAttemptService: ILoginAttemptService = mock(ILoginAttemptService::class.java)
    private val llmChatClient: LlmChatClient = mock(LlmChatClient::class.java)

    private val props = LlmProperties(enabled = true, apiKey = "test-key")
    private val service = SecurityDigestService(
        alertRepository = alertRepository,
        loginAttemptService = loginAttemptService,
        llmChatClient = llmChatClient,
        llmProperties = props
    )

    private val validLlmJson =
        """{"digest":"窗口内共 3 条告警，2 条未处置，失败登录 42 次。","focus_items":["处置 open 告警"]}"""

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(100L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun stubAggregates() {
        `when`(alertRepository.countBySeveritySince(eq(100L), anyOdt()))
            .thenReturn(mapOf("critical" to 0, "high" to 2, "medium" to 1, "low" to 0))
        `when`(alertRepository.countByStatusSince(eq(100L), anyOdt()))
            .thenReturn(mapOf("open" to 2, "investigating" to 0, "resolved" to 1, "ignored" to 0))
        `when`(alertRepository.listRecentSince(eq(100L), anyOdt(), org.mockito.ArgumentMatchers.anyInt()))
            .thenReturn(
                listOf(
                    SecurityAlertEntity(
                        id = 11L,
                        uuid = "alert-uuid",
                        alertType = "brute_force",
                        severity = "high",
                        username = "alice",
                        clientIp = "1.2.3.4",
                        status = "open",
                        occurredAt = OffsetDateTime.parse("2026-09-10T10:00:30+08:00")
                    )
                )
            )
        `when`(loginAttemptService.countFailedAttemptsByTenantSince(eq(100L), anyOdt()))
            .thenReturn(42L)
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))
    }

    // Mockito 5 any()/eq() 对引用类型返回 null —— 非空参数位置 elvis 占位（同 MembershipAttributeValuesServiceImplTest 裁定）
    private fun anyRequest(): LlmChatRequest = org.mockito.Mockito.any() ?: LlmChatRequest(system = "", user = "")
    private fun anyOdt(): java.time.OffsetDateTime = org.mockito.Mockito.any() ?: java.time.OffsetDateTime.now()

    private fun eq(value: Long): Long = org.mockito.ArgumentMatchers.eq(value) ?: value

    @Test
    fun `disabled llm throws ai not configured without calling llm`() {
        val disabled = SecurityDigestService(
            alertRepository = alertRepository,
            loginAttemptService = loginAttemptService,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = false, apiKey = "test-key")
        )

        val ex = assertThrows(ProblemException::class.java) { disabled.generate(null) }

        assertTrue(ex.message?.contains("AI 生成未启用") == true)
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `happy path returns metrics and narrative from same aggregates`() {
        stubAggregates()

        val resp = service.generate(null)

        assertEquals(7, resp.windowDays)
        assertEquals(3, resp.alertsTotal)
        assertEquals(2, resp.alertsOpen)
        assertEquals(42, resp.failedLogins)
        assertEquals(0, resp.alertsCritical)
        assertEquals(2, resp.alertsHigh)
        assertEquals(1, resp.alertsMedium)
        assertEquals(0, resp.alertsLow)
        assertTrue(resp.digest.contains("42 次"))
        assertEquals(listOf("处置 open 告警"), resp.focusItems)
        assertEquals(SecurityDigestService.STATUS_GENERATED, resp.status)
        assertTrue(resp.disclaimer.contains("metrics"))
    }

    @Test
    fun `window days clamped to bounds`() {
        stubAggregates()

        assertEquals(90, service.generate(200).windowDays)
        assertEquals(1, service.generate(0).windowDays)
        assertEquals(7, service.generate(null).windowDays)
    }

    @Test
    fun `prompt carries recent alert facts`() {
        stubAggregates()
        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        `when`(llmChatClient.complete(captor.capture() ?: LlmChatRequest(system = "", user = "")))
            .thenReturn(LlmChatResponse(validLlmJson))

        service.generate(null)

        val prompt = captor.value.user
        assertTrue(prompt.contains("brute_force"))
        assertTrue(prompt.contains("alice"))
        assertTrue(prompt.contains("\"alerts_open\":2"))
        assertTrue(captor.value.system.contains("JSON"))
    }

    @Test
    fun `malformed llm output retried once then fails with ai generation failed`() {
        stubAggregates()
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse("不是 JSON"))

        assertThrows(ProblemException::class.java) { service.generate(null) }
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `first llm failure retried and succeeded`() {
        stubAggregates()
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("transient"))
            .thenReturn(LlmChatResponse(validLlmJson))

        val resp = service.generate(null)

        assertTrue(resp.digest.contains("42 次"))
        verify(llmChatClient, times(2)).complete(anyRequest())
    }
}
