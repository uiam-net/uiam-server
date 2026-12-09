package net.uiam.audit.service.impl

import org.jooq.Condition
import org.jooq.SortField
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.req.UserActivityDigestReq
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime

/**
 * 用户行为基线解读服务单测（纯 Mockito，不连库、不打真实 LLM）。
 *
 * 覆盖：AI 开关门禁、租户归属校验、双窗口查询与聚合（失败率/深夜/IP/模块）、
 * 截断标记、窗口钳制、失败重试一次、prompt 事实。
 */
class UserActivityDigestServiceTest {

    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val auditLogService: IAuditLogService = mock(IAuditLogService::class.java)
    private val llmChatClient: LlmChatClient = mock(LlmChatClient::class.java)

    private val props = LlmProperties(enabled = true, apiKey = "test-key")
    private val service = UserActivityDigestService(
        membershipRepository = membershipRepository,
        auditLogService = auditLogService,
        llmChatClient = llmChatClient,
        llmProperties = props
    )

    private val validLlmJson =
        """{"findings":"当前窗口失败率较基线上升，且出现新的来源 IP。","risk_items":["关注失败率上升"]}"""

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(100L)
        RequestContext.setTenantCode("t-01")
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    // Mockito 5 any()/eq() 对引用类型返回 null —— 非空参数位置 elvis 占位（同 SecurityDigestServiceTest）
    private fun anyRequest(): LlmChatRequest = org.mockito.Mockito.any() ?: LlmChatRequest(system = "", user = "")
    private fun anyStr(): String? = org.mockito.Mockito.any()
    private fun anyCond(): Condition? = org.mockito.Mockito.any()
    private fun anyOrder(): Collection<SortField<*>> =
        org.mockito.Mockito.any<Collection<SortField<*>>>() ?: emptyList()
    private fun eqInt(value: Int): Int = org.mockito.ArgumentMatchers.eq(value) ?: value

    private fun stubMembership(username: String? = "zhangsan") {
        `when`(membershipRepository.findMembershipByUuid("m-uuid")).thenReturn(
            MembershipEntity(id = 42L, uuid = "m-uuid", tenantId = 100L, username = username, displayName = "张三")
        )
    }

    private fun stubWindows(current: PageResult<AuditLogEntity>, baseline: PageResult<AuditLogEntity>) {
        `when`(
            auditLogService.queryPageByFilter(
                anyStr(), anyCond(), anyOrder(), eqInt(1), eqInt(UserActivityDigestService.MAX_CONSIDERED)
            )
        ).thenReturn(current, baseline)
    }

    private fun action(
        action: String = "UPDATE",
        module: String? = "user",
        ip: String? = "1.1.1.1",
        result: String = "SUCCESS",
        hour: Int = 10
    ): AuditLogEntity = AuditLogEntity(
        uuid = "log-$action-$module-$ip-$result-$hour",
        tenantCode = "t-01",
        username = "zhangsan",
        action = action,
        module = module,
        result = result,
        clientIp = ip,
        createdAt = LocalDateTime.of(2026, 9, 10, hour, 30, 7)
    )

    @Test
    fun `digest aggregates both windows with deterministic stats`() {
        stubMembership()
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))
        // 第一次调用=当前窗口，第二次=基线窗口
        stubWindows(
            current = PageResult.of(
                listOf(
                    action(action = "UPDATE", result = "SUCCESS", hour = 10),
                    action(action = "DELETE", result = "FAILURE", hour = 23),
                    action(action = "UPDATE", result = "SUCCESS", hour = 11, ip = "2.2.2.2")
                ),
                3L, 1L, 1000L
            ),
            baseline = PageResult.of(
                listOf(action(action = "UPDATE", result = "SUCCESS", hour = 10)),
                1L, 1L, 1000L
            )
        )

        val resp = service.digest(UserActivityDigestReq(userId = "m-uuid"))

        assertEquals("m-uuid", resp.userId)
        assertEquals("zhangsan", resp.username)
        assertEquals(30, resp.baselineDays)
        assertEquals(7, resp.currentDays)
        assertEquals(3L, resp.current.totalActions)
        assertEquals(2, resp.current.successCount)
        assertEquals(1, resp.current.failureCount)
        assertEquals(1.0 / 3, resp.current.failureRate!!, 1e-9)
        assertEquals(2, resp.current.distinctIps)
        assertEquals(1, resp.current.offHoursCount)
        assertEquals("UPDATE", resp.current.topActions[0].action)
        assertEquals(1L, resp.baseline.totalActions)
        assertEquals(0.0, resp.baseline.failureRate!!, 1e-9)
        assertFalse(resp.currentTruncated)
        assertFalse(resp.baselineTruncated)
        assertEquals(UserActivityDigestService.STATUS_GENERATED, resp.status)
    }

    @Test
    fun `disabled llm throws ai not configured without touching anything`() {
        val disabled = UserActivityDigestService(
            membershipRepository = membershipRepository,
            auditLogService = auditLogService,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = false, apiKey = "test-key")
        )

        val ex = assertThrows(ProblemException::class.java) {
            disabled.digest(UserActivityDigestReq(userId = "m-uuid"))
        }

        assertTrue(ex.message?.contains("AI 生成未启用") == true)
        verifyNoInteractions(llmChatClient)
        verifyNoInteractions(auditLogService)
    }

    @Test
    fun `membership must exist within tenant`() {
        `when`(membershipRepository.findMembershipByUuid("m-uuid")).thenReturn(null)

        assertThrows(ProblemException::class.java) {
            service.digest(UserActivityDigestReq(userId = "m-uuid"))
        }

        verify(auditLogService, times(0)).queryPageByFilter(anyStr(), anyCond(), anyOrder(), eqInt(1), eqInt(1))
    }

    @Test
    fun `membership from another tenant is invisible`() {
        `when`(membershipRepository.findMembershipByUuid("m-uuid")).thenReturn(
            MembershipEntity(id = 42L, uuid = "m-uuid", tenantId = 999L, username = "zhangsan")
        )

        assertThrows(ProblemException::class.java) {
            service.digest(UserActivityDigestReq(userId = "m-uuid"))
        }
    }

    @Test
    fun `blank username refuses to search`() {
        stubMembership(username = "  ")

        val ex = assertThrows(ProblemException::class.java) {
            service.digest(UserActivityDigestReq(userId = "m-uuid"))
        }

        assertTrue(ex.message?.contains("成员缺少用户名") == true)
    }

    @Test
    fun `window days clamped to bounds`() {
        stubMembership()
        stubWindows(
            current = PageResult.of(emptyList(), 0L, 1L, 1000L),
            baseline = PageResult.of(emptyList(), 0L, 1L, 1000L)
        )
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))

        val resp = service.digest(UserActivityDigestReq(userId = "m-uuid", baselineDays = 200, currentDays = 100))

        assertEquals(UserActivityDigestService.MAX_BASELINE_DAYS, resp.baselineDays)
        assertEquals(UserActivityDigestService.MAX_CURRENT_DAYS, resp.currentDays)
    }

    @Test
    fun `window beyond cap marks truncated`() {
        stubMembership()
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))
        stubWindows(
            current = PageResult.of(
                listOf(action()),
                UserActivityDigestService.MAX_CONSIDERED.toLong() + 1,
                1L,
                UserActivityDigestService.MAX_CONSIDERED.toLong()
            ),
            baseline = PageResult.of(emptyList(), 0L, 1L, UserActivityDigestService.MAX_CONSIDERED.toLong())
        )

        val resp = service.digest(UserActivityDigestReq(userId = "m-uuid"))

        assertTrue(resp.currentTruncated)
        assertEquals(1, resp.currentConsidered)
        assertEquals(UserActivityDigestService.MAX_CONSIDERED + 1L, resp.current.totalActions)
    }

    @Test
    fun `prompt carries member and window facts with evidence rules`() {
        stubMembership()
        stubWindows(
            current = PageResult.of(listOf(action()), 1L, 1L, 1000L),
            baseline = PageResult.of(emptyList(), 0L, 1L, 1000L)
        )
        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        `when`(llmChatClient.complete(captor.capture() ?: LlmChatRequest(system = "", user = "")))
            .thenReturn(LlmChatResponse(validLlmJson))

        service.digest(UserActivityDigestReq(userId = "m-uuid"))

        val request = captor.value
        assertTrue(request.user.contains("张三"))
        assertTrue(request.user.contains("display_name"))
        assertTrue(request.system.contains("只引用给定统计数字"))
        assertTrue(request.system.contains("基线窗口为空"))
        assertTrue(request.system.contains("JSON"))
    }

    @Test
    fun `retries once then gives up`() {
        stubMembership()
        stubWindows(
            current = PageResult.of(emptyList(), 0L, 1L, 1000L),
            baseline = PageResult.of(emptyList(), 0L, 1L, 1000L)
        )
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenThrow(RuntimeException("上游仍超时"))

        val ex = assertThrows(ProblemException::class.java) {
            service.digest(UserActivityDigestReq(userId = "m-uuid"))
        }

        assertTrue(ex.message?.contains("用户行为基线解读生成失败") == true)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `retries once then succeeds`() {
        stubMembership()
        stubWindows(
            current = PageResult.of(emptyList(), 0L, 1L, 1000L),
            baseline = PageResult.of(emptyList(), 0L, 1L, 1000L)
        )
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenReturn(LlmChatResponse(validLlmJson))

        val resp = service.digest(UserActivityDigestReq(userId = "m-uuid"))

        assertEquals(UserActivityDigestService.STATUS_GENERATED, resp.status)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }
}
