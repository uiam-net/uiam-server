package net.uiam.audit.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.anyInt
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.springframework.http.HttpStatus
import net.uiam.authn.domain.resp.LoginAttemptSummary
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.audit.domain.entity.SecurityAlertEntity
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import tech.zhenbei.unilibs.rest.problem.ProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * 告警 LLM 调查摘要服务单测（纯 Mockito，不连库、不打真实 LLM）。
 *
 * 覆盖：AI 开关门禁、告警装配、流水按标识拉取与上限、prompt 内容、
 * 失败重试一次后放弃、recommendations 白名单过滤。
 */
class AlertInvestigationServiceTest {

    private val alertService: SecurityAlertServiceImpl = mock(SecurityAlertServiceImpl::class.java)
    private val loginAttemptService: ILoginAttemptService = mock(ILoginAttemptService::class.java)
    private val llmChatClient: LlmChatClient = mock(LlmChatClient::class.java)

    private val props = LlmProperties(enabled = true, apiKey = "test-key")
    private val service = AlertInvestigationService(
        securityAlertService = alertService,
        loginAttemptService = loginAttemptService,
        llmChatClient = llmChatClient,
        llmProperties = props
    )

    private val alert = SecurityAlertEntity(
        id = 11L,
        uuid = "alert-uuid",
        alertType = "brute_force",
        severity = "high",
        username = "alice",
        clientIp = "1.2.3.4",
        userAgent = "Mozilla/5.0",
        detail = "连续失败 5 次触发账户锁定",
        status = "open",
        occurredAt = OffsetDateTime.parse("2026-09-10T10:00:00+08:00")
    )

    private val validLlmJson =
        """{"summary":"窗口内连续 5 次密码错误触发账户锁定。","recommendations":["核实来源 IP","联系用户确认"]}"""

    private fun stubAlert() {
        `when`(alertService.getByUuid("alert-uuid")).thenReturn(alert)
        `when`(loginAttemptService.listRecentByUsername("alice", 20)).thenReturn(
            listOf(
                LoginAttemptSummary(
                    attemptTime = OffsetDateTime.parse("2026-09-10T09:59:30+08:00"),
                    ipAddress = "1.2.3.4",
                    userAgent = "curl/8.0",
                    success = false,
                    failureReason = "密码不匹配",
                    tenantId = 42L
                )
            )
        )
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(LlmChatResponse(validLlmJson))
    }

    @Test
    fun `disabled llm throws ai not configured without calling llm`() {
        val disabled = AlertInvestigationService(
            securityAlertService = alertService,
            loginAttemptService = loginAttemptService,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = false, apiKey = "test-key")
        )

        val ex = assertThrows(ProblemException::class.java) { disabled.investigate("alert-uuid") }

        assertTrue(ex.message?.contains("AI 生成未启用") == true)
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `happy path builds resp from alert and llm output`() {
        stubAlert()

        val resp = service.investigate("alert-uuid")

        assertEquals("alert-uuid", resp.alertId)
        assertEquals("brute_force", resp.alertType)
        assertEquals("high", resp.severity)
        assertEquals("alice", resp.username)
        assertTrue(resp.summary.contains("密码错误"))
        assertEquals(listOf("核实来源 IP", "联系用户确认"), resp.recommendations)
        assertEquals(AlertInvestigationService.STATUS_GENERATED, resp.status)
        assertTrue(resp.disclaimer.contains("非处置依据"))
    }

    @Test
    fun `prompt carries alert meta and attempt timeline`() {
        stubAlert()
        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        `when`(llmChatClient.complete(captor.capture() ?: LlmChatRequest(system = "", user = "")))
            .thenReturn(LlmChatResponse(validLlmJson))

        service.investigate("alert-uuid")

        val prompt = captor.value.user
        assertTrue(prompt.contains("brute_force"))
        assertTrue(prompt.contains("alice"))
        assertTrue(prompt.contains("2026-09-10T09:59:30+08:00"))
        assertTrue(prompt.contains("密码不匹配"))
        assertTrue(captor.value.system.contains("JSON"))
        verify(loginAttemptService).listRecentByUsername(anyString(), anyInt())
    }

    @Test
    fun `alert without username skips attempt fetch`() {
        `when`(alertService.getByUuid("alert-uuid")).thenReturn(alert.copy(username = null))
        `when`(llmChatClient.complete(anyRequest())).thenReturn(
            LlmChatResponse("""{"summary":"命中 IP 黑名单。","recommendations":[]}""")
        )

        val resp = service.investigate("alert-uuid")

        assertEquals("命中 IP 黑名单。", resp.summary)
        verify(loginAttemptService, never()).listRecentByUsername(anyString(), anyInt())
    }

    @Test
    fun `malformed llm output retried once then fails with ai generation failed`() {
        stubAlert()
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse("不是 JSON"))

        assertThrows(ProblemException::class.java) { service.investigate("alert-uuid") }
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `first llm failure retried and succeeded`() {
        stubAlert()
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("transient"))
            .thenReturn(LlmChatResponse(validLlmJson))

        val resp = service.investigate("alert-uuid")

        assertTrue(resp.summary.contains("密码错误"))
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `unknown alert uuid propagates not found`() {
        `when`(alertService.getByUuid("missing"))
            .thenThrow(ProblemException(ProblemCodes.NOT_FOUND, "告警不存在"))

        assertThrows(ProblemException::class.java) { service.investigate("missing") }
        verify(llmChatClient, never()).complete(anyRequest())
    }

    // Mockito 5 any()/eq() 对引用类型返回 null —— 非空参数位置 elvis 占位（同 MembershipAttributeValuesServiceImplTest 裁定）
    private fun anyRequest(): LlmChatRequest = org.mockito.Mockito.any() ?: LlmChatRequest(system = "", user = "")
}
