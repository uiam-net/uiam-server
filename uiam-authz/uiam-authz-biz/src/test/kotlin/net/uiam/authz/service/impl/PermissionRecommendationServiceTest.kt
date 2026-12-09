package net.uiam.authz.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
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
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.repository.PermissionRepository
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 权限集推荐服务单测（纯 Mockito，不连库、不打真实 LLM）。
 *
 * 覆盖：AI 开关门禁、需求描述校验、空目录、目录截断 truncated 标记、
 * 白名单外 code 丢弃映射、uuid/type 回填、失败重试一次。
 */
class PermissionRecommendationServiceTest {

    private val permissionRepository: PermissionRepository = mock(PermissionRepository::class.java)
    private val llmChatClient: LlmChatClient = mock(LlmChatClient::class.java)

    private val props = LlmProperties(enabled = true, apiKey = "test-key")
    private val service = PermissionRecommendationService(
        permissionRepository = permissionRepository,
        llmChatClient = llmChatClient,
        llmProperties = props
    )

    private fun entity(uuid: String, code: String, name: String, type: String = "api") = PermissionEntity(
        uuid = uuid,
        code = code,
        name = name,
        type = type,
        category = "OTHER",
        description = "$name 描述"
    )

    private val catalog = listOf(
        entity("p-audit-read", "audit:log:read", "审计日志查看"),
        entity("p-audit-export", "audit:log:export", "审计日志导出"),
        entity("p-user-read", "user:read", "用户查询", type = "menu")
    )

    private val validLlmJson = """
        {"summary":"推荐 2 项审计权限","recommendations":[
          {"code":"audit:log:read","reason":"满足查看审计数据"},
          {"code":"audit:log:export","reason":"满足导出审计数据"},
          {"code":"made:up:code","reason":"不在目录内应被丢弃"},
          {"code":"audit:log:read","reason":"重复项应被去重"}
        ]}
    """.trimIndent()

    // Mockito 5 any()/capture() 对引用类型返回 null —— 非空参数位置 elvis 占位
    private fun anyRequest(): LlmChatRequest = org.mockito.Mockito.any() ?: LlmChatRequest(system = "", user = "")

    @Test
    fun `recommends permissions from catalog with whitelist filtering`() {
        `when`(permissionRepository.findAllActive()).thenReturn(catalog)
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))

        val resp = service.recommend("  运营需要查看和导出审计数据  ")

        assertEquals("运营需要查看和导出审计数据", resp.requirement)
        assertEquals("推荐 2 项审计权限", resp.summary)
        assertEquals(2, resp.recommendations.size)
        assertEquals("audit:log:read", resp.recommendations[0].permission.code)
        assertEquals("p-audit-read", resp.recommendations[0].permission.uuid)
        assertEquals("审计日志查看", resp.recommendations[0].permission.name)
        assertEquals("满足查看审计数据", resp.recommendations[0].reason)
        assertEquals(3, resp.consideredCount)
        assertFalse(resp.truncated)
        assertEquals(PermissionRecommendationService.STATUS_GENERATED, resp.status)
        assertTrue(resp.disclaimer.contains("人工确认"))
    }

    @Test
    fun `disabled llm throws ai not configured without calling anything`() {
        val disabled = PermissionRecommendationService(
            permissionRepository = permissionRepository,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = false, apiKey = "test-key")
        )

        val ex = assertThrows(ProblemException::class.java) { disabled.recommend("需求") }

        assertTrue(ex.message?.contains("AI 生成未启用") == true)
        verifyNoInteractions(llmChatClient)
        verifyNoInteractions(permissionRepository)
    }

    @Test
    fun `rejects blank requirement`() {
        val ex = assertThrows(ProblemException::class.java) { service.recommend("   ") }

        assertTrue(ex.message?.contains("需求描述不能为空") == true)
        verifyNoInteractions(llmChatClient)
    }

    @Test
    fun `rejects oversized requirement`() {
        val ex = assertThrows(ProblemException::class.java) { service.recommend("需".repeat(501)) }

        assertTrue(ex.message?.contains("500") == true)
        verifyNoInteractions(llmChatClient)
    }

    @Test
    fun `rejects empty catalog`() {
        `when`(permissionRepository.findAllActive()).thenReturn(emptyList())

        val ex = assertThrows(ProblemException::class.java) { service.recommend("需求") }

        assertTrue(ex.message?.contains("权限目录为空") == true)
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `catalog larger than cap is truncated with flag and considered count`() {
        val bigCatalog = (1..450).map { entity("p-$it", "code:$it", "权限$it") }
        `when`(permissionRepository.findAllActive()).thenReturn(bigCatalog)
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(LlmChatResponse("""{"summary":"无匹配","recommendations":[]}"""))

        val resp = service.recommend("需求")

        assertEquals(PermissionRecommendationService.MAX_CANDIDATES, resp.consideredCount)
        assertTrue(resp.truncated)
    }

    @Test
    fun `prompt embeds requirement and catalog codes only`() {
        `when`(permissionRepository.findAllActive()).thenReturn(catalog)
        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        `when`(llmChatClient.complete(captor.capture() ?: LlmChatRequest(system = "", user = "")))
            .thenReturn(LlmChatResponse(validLlmJson))

        service.recommend("审计数据")

        val request = captor.value
        assertTrue(request.user.contains("审计数据"))
        assertTrue(request.user.contains("audit:log:export"))
        assertTrue(request.system.contains("禁止编造"))
    }

    @Test
    fun `retries once then gives up`() {
        `when`(permissionRepository.findAllActive()).thenReturn(catalog)
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenThrow(RuntimeException("上游仍超时"))

        val ex = assertThrows(ProblemException::class.java) { service.recommend("需求") }

        assertTrue(ex.message?.contains("权限推荐生成失败") == true)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `retries once then succeeds`() {
        `when`(permissionRepository.findAllActive()).thenReturn(catalog)
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenReturn(LlmChatResponse(validLlmJson))

        val resp = service.recommend("需求")

        assertEquals(2, resp.recommendations.size)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }
}
