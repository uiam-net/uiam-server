package net.uiam.audit.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime

/**
 * 审计自然语言查询服务单测（纯 Mockito，不连库、不打真实 LLM）。
 *
 * 覆盖：AI 开关门禁、问题长度校验、翻译参数→queryPage 逐项断言、
 * 失败重试一次、Brief 映射与截断、空结果。
 */
class AuditNaturalQueryServiceTest {

    private val auditLogService: IAuditLogService = mock(IAuditLogService::class.java)
    private val llmChatClient: LlmChatClient = mock(LlmChatClient::class.java)

    private val props = LlmProperties(enabled = true, apiKey = "test-key")
    private val service = AuditNaturalQueryService(
        auditLogService = auditLogService,
        llmChatClient = llmChatClient,
        llmProperties = props
    )

    private val validLlmJson =
        """{"audit_type":"AUTHENTICATION","action":"LOGIN_FAILED","result":"FAILURE",
           "keyword":"张三","hours_back":48,"limit":30}"""

    // Mockito 5 any()/eq()/capture() 对引用类型返回 null —— 非空参数位置 elvis 占位
    // （同 SecurityDigestServiceTest / MembershipAttributeValuesServiceImplTest 裁定）
    private fun anyRequest(): LlmChatRequest = org.mockito.Mockito.any() ?: LlmChatRequest(system = "", user = "")

    private fun anyLdt(): LocalDateTime = org.mockito.ArgumentMatchers.any() ?: LocalDateTime.now()

    @Test
    fun `answers with translated bounded query`() {
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))
        `when`(
            auditLogService.queryPage(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), anyLdt(), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.anyInt()
            )
        ).thenReturn(pageOf(loginFailedEntity(), readEntity()))

        val resp = service.answer("  昨天张三的登录失败有哪些？  ", tenantCode = "t-01")

        assertEquals("昨天张三的登录失败有哪些？", resp.question)
        assertEquals("AUTHENTICATION", resp.interpreted.auditType)
        assertEquals("LOGIN_FAILED", resp.interpreted.action)
        assertEquals("FAILURE", resp.interpreted.result)
        assertEquals("张三", resp.interpreted.keyword)
        assertEquals(48, resp.interpreted.hoursBack)
        assertEquals(30, resp.interpreted.limit)
        assertEquals(2, resp.total)
        assertEquals(2, resp.logs.size)
        assertEquals("log-uuid-1", resp.logs[0].uuid)
        assertEquals("1.2.3.4", resp.logs[0].clientIp)
        assertEquals("FAILURE", resp.logs[0].result)
        assertEquals(AuditNaturalQueryService.STATUS_GENERATED, resp.status)
        assertTrue(resp.disclaimer.contains("AI"))

        // 翻译参数逐项断言（时间窗起点为任意 now 推算值，终点不设）
        verify(auditLogService).queryPage(
            org.mockito.ArgumentMatchers.eq("t-01"),
            org.mockito.ArgumentMatchers.eq(AuditTypeEnum.AUTHENTICATION),
            org.mockito.ArgumentMatchers.eq(AuditActionEnum.LOGIN_FAILED),
            org.mockito.ArgumentMatchers.isNull(),
            org.mockito.ArgumentMatchers.isNull(),
            org.mockito.ArgumentMatchers.eq("FAILURE"),
            org.mockito.ArgumentMatchers.eq("张三"),
            anyLdt(),
            org.mockito.ArgumentMatchers.isNull(),
            org.mockito.ArgumentMatchers.eq(1),
            org.mockito.ArgumentMatchers.eq(30)
        )
    }

    @Test
    fun `passes null tenant code for system admin global query`() {
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))
        `when`(
            auditLogService.queryPage(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), anyLdt(), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.anyInt()
            )
        ).thenReturn(pageOf())

        val resp = service.answer("最近有哪些登录失败", tenantCode = null)

        assertNull(resp.interpreted.username)
        verify(auditLogService).queryPage(
            org.mockito.ArgumentMatchers.isNull(),
            org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
            anyLdt(), org.mockito.ArgumentMatchers.isNull(),
            org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.anyInt()
        )
    }

    @Test
    fun `disabled llm throws ai not configured without calling anything`() {
        val disabled = AuditNaturalQueryService(
            auditLogService = auditLogService,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = false, apiKey = "test-key")
        )

        val ex = assertThrows(ProblemException::class.java) { disabled.answer("登录失败", "t-01") }

        assertTrue(ex.message?.contains("AI 生成未启用") == true)
        verifyNoInteractions(llmChatClient)
        verifyNoInteractions(auditLogService)
    }

    @Test
    fun `rejects blank question`() {
        val ex = assertThrows(ProblemException::class.java) { service.answer("   ", "t-01") }

        assertTrue(ex.message?.contains("问题不能为空") == true)
        verifyNoInteractions(llmChatClient)
    }

    @Test
    fun `rejects oversized question`() {
        val ex = assertThrows(ProblemException::class.java) { service.answer("问".repeat(501), "t-01") }

        assertTrue(ex.message?.contains("500") == true)
        verifyNoInteractions(llmChatClient)
    }

    @Test
    fun `retries once then gives up`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenThrow(RuntimeException("上游仍超时"))

        val ex = assertThrows(ProblemException::class.java) { service.answer("登录失败", "t-01") }

        assertTrue(ex.message?.contains("审计查询参数翻译失败") == true)
        verify(llmChatClient, times(2)).complete(anyRequest())
        verifyNoInteractions(auditLogService)
    }

    @Test
    fun `retries once then succeeds`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenReturn(LlmChatResponse(validLlmJson))
        `when`(
            auditLogService.queryPage(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), anyLdt(), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.anyInt()
            )
        ).thenReturn(pageOf())

        val resp = service.answer("登录失败", "t-01")

        assertEquals(AuditNaturalQueryService.STATUS_GENERATED, resp.status)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `prompt carries question and live enum whitelist`() {
        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        `when`(llmChatClient.complete(captor.capture() ?: LlmChatRequest(system = "", user = "")))
            .thenReturn(LlmChatResponse(validLlmJson))
        `when`(
            auditLogService.queryPage(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), anyLdt(), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.anyInt()
            )
        ).thenReturn(pageOf())

        service.answer("谁删了用户", "t-01")

        val request = captor.value
        assertTrue(request.user.contains("谁删了用户"))
        assertTrue(request.system.contains("LOGIN_FAILED"))
        assertTrue(request.system.contains("TENANT_MISMATCH"))
    }

    @Test
    fun `empty page maps to empty logs with zero total`() {
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))
        `when`(
            auditLogService.queryPage(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), anyLdt(), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.anyInt()
            )
        ).thenReturn(pageOf())

        val resp = service.answer("没人见过的操作", "t-01")

        assertEquals(0, resp.total)
        assertTrue(resp.logs.isEmpty())
    }

    @Test
    fun `description truncated in brief mapping`() {
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))
        `when`(
            auditLogService.queryPage(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), anyLdt(), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.anyInt()
            )
        ).thenReturn(pageOf(loginFailedEntity(description = "长".repeat(500))))

        val resp = service.answer("登录失败", "t-01")

        assertEquals(AuditNaturalQueryService.MAX_DESCRIPTION_LENGTH, resp.logs[0].description?.length)
    }

    private fun loginFailedEntity(
        uuid: String = "log-uuid-1",
        description: String = "登录失败 zhangsan"
    ): AuditLogEntity = AuditLogEntity(
        id = 11L,
        uuid = uuid,
        tenantCode = "t-01",
        auditType = "AUTHENTICATION",
        action = "LOGIN_FAILED",
        module = "authn",
        description = description,
        username = "zhangsan",
        clientIp = "1.2.3.4",
        result = "FAILURE",
        createdAt = LocalDateTime.parse("2026-09-10T09:59:07")
    )

    private fun readEntity(): AuditLogEntity = AuditLogEntity(
        id = 12L,
        uuid = "log-uuid-2",
        tenantCode = "t-01",
        auditType = "DATA",
        action = "READ",
        module = "user",
        description = "查询用户",
        username = "lisi",
        result = "SUCCESS",
        createdAt = LocalDateTime.parse("2026-09-10T10:05:00")
    )

    private fun pageOf(vararg entities: AuditLogEntity): PageResult<AuditLogEntity> =
        PageResult.of(entities.toList(), entities.size.toLong(), 1L, 30L)
}
