package net.uiam.audit.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.anyCollection
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.ArgumentMatchers.isNull
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import net.uiam.audit.domain.entity.RiskLabelEntity
import net.uiam.audit.domain.enums.IdentityQueryIntentEnum
import net.uiam.audit.repository.RiskLabelRepository
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime
import java.time.OffsetDateTime
import org.jooq.Condition
import org.jooq.SortField

/**
 * 身份域自然语言查询服务单测（纯 Mockito，不连库、不打真实 LLM）。
 *
 * 覆盖：AI 开关门禁、问题校验、UNMAPPED（意图/关键词缺失）、四意图分发与
 * 参数逐项断言、dormant cutoff 与排序、风险标签软删过滤、失败重试一次。
 */
class IdentityNaturalQueryServiceTest {

    private val auditLogService: IAuditLogService = mock(IAuditLogService::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val riskLabelRepository: RiskLabelRepository = mock(RiskLabelRepository::class.java)
    private val llmChatClient: LlmChatClient = mock(LlmChatClient::class.java)

    private val props = LlmProperties(enabled = true, apiKey = "test-key")
    private val service = IdentityNaturalQueryService(
        auditLogService = auditLogService,
        membershipRepository = membershipRepository,
        riskLabelRepository = riskLabelRepository,
        llmChatClient = llmChatClient,
        llmProperties = props
    )

    // Mockito 5 对引用类型返回 null —— 非空参数位置 elvis 占位（同 AuditNaturalQueryServiceTest 裁定）
    private fun anyRequest(): LlmChatRequest = org.mockito.Mockito.any() ?: LlmChatRequest(system = "", user = "")
    private fun anyPage(): PageResult<MembershipEntity> =
        org.mockito.Mockito.any() ?: PageResult.of(emptyList<MembershipEntity>(), 0L, 1L, 20L)
    private fun anyCond(): Condition? = isNull()
    private fun anySort(): Collection<SortField<*>> = anyCollection() ?: MembershipRepository.DEFAULT_SORT
    private fun anyStringNN(): String = anyString() ?: ""
    private fun anyIdList(): List<Long> = org.mockito.ArgumentMatchers.anyList() ?: emptyList()

    @Test
    fun `answers role holders with translated keyword`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(LlmChatResponse("""{"intent":"ROLE_HOLDERS","keyword":"财务","limit":20}"""))
        `when`(
            membershipRepository.pageMembershipsByRoleKeywordFilter(
                anyStringNN(), anyCond(), anySort(), anyLong(), anyLong()
            )
        ).thenReturn(pageOf(member("m-1", "zhangsan"), member("m-2", "lisi")))

        val resp = service.answer("谁有财务相关的角色？", tenantId = 1L, tenantCode = "t-01")

        assertEquals(IdentityNaturalQueryService.STATUS_GENERATED, resp.status)
        assertEquals("ROLE_HOLDERS", resp.interpreted.intent)
        assertEquals("财务", resp.interpreted.keyword)
        assertNull(resp.interpreted.days)
        assertNull(resp.interpreted.labelCode)
        assertEquals(20, resp.interpreted.limit)
        assertEquals(2, resp.total)
        assertEquals("m-1", resp.results[0].uuid)
        assertEquals("zhangsan", resp.results[0].username)
        assertEquals("名-zhangsan", resp.results[0].displayName)
        assertEquals("STANDARD", resp.results[0].memberType)
        assertEquals(1, resp.results[0].status)
        assertTrue(resp.disclaimer.contains("AI"))
        verify(membershipRepository).pageMembershipsByRoleKeywordFilter(
            eq("财务") ?: "财务", isNull(), anySort(), eq(1L) ?: 1L, eq(20L) ?: 20L
        )
    }

    @Test
    fun `answers permission holders via permission repository`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(LlmChatResponse("""{"intent":"PERMISSION_HOLDERS","keyword":"导出报表"}"""))
        `when`(
            membershipRepository.pageMembershipsByPermissionKeywordFilter(
                anyStringNN(), anyCond(), anySort(), anyLong(), anyLong()
            )
        ).thenReturn(pageOf(member("m-9", "wangwu")))

        val resp = service.answer("谁能导出报表", tenantId = 1L, tenantCode = "t-01")

        assertEquals("PERMISSION_HOLDERS", resp.interpreted.intent)
        assertEquals("导出报表", resp.interpreted.keyword)
        assertEquals(1, resp.total)
        assertEquals("m-9", resp.results[0].uuid)
        verify(membershipRepository).pageMembershipsByPermissionKeywordFilter(
            eq("导出报表") ?: "导出报表", isNull(), anySort(), eq(1L) ?: 1L, eq(20L) ?: 20L
        )
    }

    @Test
    fun `dormant members order never-login first then by last login asc`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(LlmChatResponse("""{"intent":"DORMANT_MEMBERS","days":90,"limit":2}"""))
        val now = LocalDateTime.now()
        `when`(auditLogService.findLastSuccessfulLogins("t-01")).thenReturn(
            mapOf(
                "zhangsan" to now.minusDays(1),   // 近期登录 → 不休眠
                "lisi" to now.minusDays(200)      // 90 天前登录 → 休眠
            )
        )
        `when`(
            membershipRepository.listMembershipsByTenant(eq(1L) ?: 1L, eq(1) ?: 1, isNull())
        ).thenReturn(
            listOf(
                member("m-1", "zhangsan"),
                member("m-2", "lisi"),
                member("m-3", "wangwu")           // 从未登录 → 最休眠
            )
        )

        val resp = service.answer("哪些人超过 90 天没登录了", tenantId = 1L, tenantCode = "t-01")

        assertEquals("DORMANT_MEMBERS", resp.interpreted.intent)
        assertEquals(90, resp.interpreted.days)
        assertNull(resp.interpreted.keyword)
        assertEquals(2, resp.total)
        assertEquals("m-3", resp.results[0].uuid)   // 从未登录排最前
        assertNull(resp.results[0].lastLoginAt)
        assertEquals("m-2", resp.results[1].uuid)   // 更早登录次之
        assertEquals(200, java.time.Duration.between(
            java.time.LocalDateTime.parse(resp.results[1].lastLoginAt), now
        ).toDays().let { Math.abs(it) })
        verify(membershipRepository).listMembershipsByTenant(eq(1L) ?: 1L, eq(1) ?: 1, isNull())
    }

    @Test
    fun `risk label members attach labels and drop soft-deleted members`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(LlmChatResponse("""{"intent":"RISK_LABEL_MEMBERS","label_code":"DEPARTING","limit":20}"""))
        `when`(riskLabelRepository.listActiveByLabelCode(eq(1L) ?: 1L, eq("DEPARTING") ?: "DEPARTING")).thenReturn(
            listOf(
                riskLabel(membershipId = 101L, labelCode = "DEPARTING"),
                riskLabel(membershipId = 102L, labelCode = "DEPARTING")
            )
        )
        `when`(membershipRepository.findMembershipsByIds(anyIdList())).thenReturn(
            listOf(
                member("m-1", "zhangsan").apply { id = 101L },
                member("m-2", "lisi").apply { id = 102L },
                member("m-3", "wangwu").apply { id = 103L; deletedAt = OffsetDateTime.now() } // 已软删
            )
        )

        val resp = service.answer("目前谁在离职监控名单里", tenantId = 1L, tenantCode = "t-01")

        assertEquals("RISK_LABEL_MEMBERS", resp.interpreted.intent)
        assertEquals("DEPARTING", resp.interpreted.labelCode)
        assertEquals(2, resp.total)
        assertEquals(2, resp.results.size)
        assertEquals("m-1", resp.results[0].uuid)
        assertEquals(listOf("DEPARTING"), resp.results[0].labels)
        assertTrue(resp.results.none { it.uuid == "m-3" })
    }

    @Test
    fun `generic risk label question queries all active labels`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(LlmChatResponse("""{"intent":"RISK_LABEL_MEMBERS","limit":20}"""))
        `when`(riskLabelRepository.listActiveByLabelCode(eq(1L) ?: 1L, isNull())).thenReturn(
            listOf(
                riskLabel(membershipId = 101L, labelCode = "TOXIC_PERMISSIONS"),
                riskLabel(membershipId = 101L, labelCode = "HIGH_PRIVILEGE"),
                riskLabel(membershipId = 102L, labelCode = "NEW_IP")
            )
        )
        `when`(membershipRepository.findMembershipsByIds(anyIdList())).thenReturn(
            listOf(
                member("m-1", "zhangsan").apply { id = 101L },
                member("m-2", "lisi").apply { id = 102L }
            )
        )

        val resp = service.answer("有哪些人带着风险标签", tenantId = 1L, tenantCode = "t-01")

        assertEquals(2, resp.total)
        assertNull(resp.interpreted.labelCode)
        assertEquals(setOf("TOXIC_PERMISSIONS", "HIGH_PRIVILEGE"), resp.results[0].labels.toSet())
        assertEquals(listOf("NEW_IP"), resp.results[1].labels)
    }

    @Test
    fun `unmapped intent returns empty result without touching repositories`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(LlmChatResponse("""{"intent":null,"limit":20}"""))

        val resp = service.answer("今天天气怎么样", tenantId = 1L, tenantCode = "t-01")

        assertEquals(IdentityNaturalQueryService.STATUS_UNMAPPED, resp.status)
        assertNull(resp.interpreted.intent)
        assertEquals(0, resp.total)
        assertTrue(resp.results.isEmpty())
        verifyNoInteractions(membershipRepository)
        verifyNoInteractions(riskLabelRepository)
        verifyNoInteractions(auditLogService)
    }

    @Test
    fun `keyword intent without keyword falls back to unmapped`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenReturn(LlmChatResponse("""{"intent":"ROLE_HOLDERS","keyword":null}"""))

        val resp = service.answer("帮我查点东西", tenantId = 1L, tenantCode = "t-01")

        assertEquals(IdentityNaturalQueryService.STATUS_UNMAPPED, resp.status)
        assertEquals("ROLE_HOLDERS", resp.interpreted.intent)
        verifyNoInteractions(membershipRepository)
    }

    @Test
    fun `disabled llm throws ai not configured without calling anything`() {
        val disabled = IdentityNaturalQueryService(
            auditLogService = auditLogService,
            membershipRepository = membershipRepository,
            riskLabelRepository = riskLabelRepository,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = false, apiKey = "test-key")
        )

        val ex = assertThrows(ProblemException::class.java) {
            disabled.answer("谁有财务角色", 1L, "t-01")
        }

        assertTrue(ex.message?.contains("AI 生成未启用") == true)
        verifyNoInteractions(llmChatClient)
        verifyNoInteractions(membershipRepository)
    }

    @Test
    fun `rejects blank and oversized question`() {
        val blank = assertThrows(ProblemException::class.java) { service.answer("   ", 1L, "t-01") }
        assertTrue(blank.message?.contains("问题不能为空") == true)

        val oversized = assertThrows(ProblemException::class.java) {
            service.answer("问".repeat(501), 1L, "t-01")
        }
        assertTrue(oversized.message?.contains("500") == true)
        verifyNoInteractions(llmChatClient)
    }

    @Test
    fun `retries once then gives up`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenThrow(RuntimeException("上游仍超时"))

        val ex = assertThrows(ProblemException::class.java) { service.answer("谁有财务角色", 1L, "t-01") }

        assertTrue(ex.message?.contains("身份查询参数翻译失败") == true)
        verify(llmChatClient, times(2)).complete(anyRequest())
        verifyNoInteractions(membershipRepository)
    }

    @Test
    fun `retries once then succeeds`() {
        `when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenReturn(LlmChatResponse("""{"intent":"ROLE_HOLDERS","keyword":"财务"}"""))
        `when`(
            membershipRepository.pageMembershipsByRoleKeywordFilter(
                anyStringNN(), anyCond(), anySort(), anyLong(), anyLong()
            )
        ).thenReturn(pageOf())

        val resp = service.answer("谁有财务角色", 1L, "t-01")

        assertEquals(IdentityNaturalQueryService.STATUS_GENERATED, resp.status)
        verify(llmChatClient, times(2)).complete(anyRequest())
    }

    @Test
    fun `prompt carries question and live enum whitelist`() {
        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        `when`(llmChatClient.complete(captor.capture() ?: LlmChatRequest(system = "", user = "")))
            .thenReturn(LlmChatResponse("""{"intent":null}"""))

        service.answer("谁有财务权限", 1L, "t-01")

        val request = captor.value
        assertTrue(request.user.contains("谁有财务权限"))
        assertTrue(request.system.contains("ROLE_HOLDERS"))
        assertTrue(request.system.contains("TOXIC_PERMISSIONS"))
        assertTrue(request.system.contains("JSON"))
    }

    private fun member(uuid: String, username: String): MembershipEntity = MembershipEntity(
        id = 100L,
        uuid = uuid,
        tenantId = 1L,
        username = username,
        displayName = "名-$username",
        memberType = "STANDARD",
        status = 1,
        createdAt = OffsetDateTime.parse("2026-01-01T00:00:00Z")
    )

    private fun riskLabel(membershipId: Long, labelCode: String): RiskLabelEntity = RiskLabelEntity(
        id = membershipId,
        tenantId = 1L,
        membershipId = membershipId,
        username = "u-$membershipId",
        labelCode = labelCode,
        active = true
    )

    private fun pageOf(vararg members: MembershipEntity): PageResult<MembershipEntity> =
        PageResult.of(members.toList(), members.size.toLong(), 1L, 20L)
}
