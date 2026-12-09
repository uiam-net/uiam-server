package net.uiam.authz.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum
import net.uiam.authz.repository.RoleMiningRepository
import net.uiam.authz.repository.RoleMiningRepository.MatrixRow
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime

/**
 * 角色挖掘服务测试（role-mining S6）。
 *
 * 钉死：矩阵映射与三分类口径、截断、AI 门禁、空矩阵拒绝、重试、
 * LLM 引用按角色作用域钳制（同一权限码在不同角色状态不同）。
 */
class RoleMiningServiceTest {

    private val repository = Mockito.mock(RoleMiningRepository::class.java)
    private val llmChatClient = Mockito.mock(LlmChatClient::class.java)
    private val props = LlmProperties(enabled = true, apiKey = "test-key")
    private val service = RoleMiningService(repository, llmChatClient, props)

    // Mockito 5 空匹配器兜底（非空参数位 elvis 占位，既定裁定）
    private fun anyMatrix(): MatrixRow = Mockito.any() ?: matrix("r", "p")
    private fun anySince(): LocalDateTime = Mockito.any() ?: LocalDateTime.now()
    private fun anyStatus(): PermissionUsageStatusEnum? = Mockito.any()
    private fun anyPageNum(): Long = Mockito.any<Long>() ?: 1L
    private fun anyPageSize(): Long = Mockito.any<Long>() ?: 20L

    private fun matrix(
        roleCode: String,
        permCode: String,
        totalUseCount: Long = 0L,
        lastUsedAt: LocalDateTime? = null,
        holderCount: Int = 3,
    ) = MatrixRow(
        roleUuid = "uuid-$roleCode",
        roleCode = roleCode,
        roleName = "角色-$roleCode",
        holderCount = holderCount,
        permissionUuid = "uuid-$permCode",
        permissionCode = permCode,
        permissionName = "权限-$permCode",
        method = "GET",
        path = "/admv1/$permCode",
        totalUseCount = totalUseCount,
        memberCount = if (totalUseCount > 0) 2 else 0,
        activeMemberCount = 1,
        lastUsedAt = lastUsedAt,
    )

    @Test
    fun `matrix rows mapped with three-way status`() {
        val since = LocalDateTime.now().minusDays(30)
        Mockito.`when`(
            repository.pagePermissionUsageMatrix(Mockito.eq(1L), anySince(), anyStatus(), anyPageNum(), anyPageSize())
        ).thenReturn(
            PageResult.of(
                listOf(
                    matrix("r1", "p_never"),
                    matrix("r1", "p_active", totalUseCount = 5L, lastUsedAt = since.plusHours(1)),
                    matrix("r1", "p_dormant", totalUseCount = 7L, lastUsedAt = since.minusHours(1)),
                ),
                3L, 1L, 20L,
            )
        )

        val page = service.pageMatrix(1L, 30, null, 1L, 20L)

        assertEquals("NEVER_USED", page.data[0].usageStatus)
        assertEquals("ACTIVE", page.data[1].usageStatus)
        assertEquals("DORMANT", page.data[2].usageStatus)
        assertEquals("uuid-r1", page.data[0].roleUuid)
        assertEquals(3, page.data[0].holderCount)
        assertEquals(3L, page.pagination.total)
    }

    @Test
    fun `invalid status rejected before repository`() {
        assertThrows(ProblemException::class.java) { service.pageMatrix(1L, 30, "SLEEPING", 1L, 20L) }
        Mockito.verifyNoInteractions(repository)
    }

    @Test
    fun `window days clamped 1-365 default 30`() {
        Mockito.`when`(
            repository.pagePermissionUsageMatrix(Mockito.eq(1L), anySince(), anyStatus(), anyPageNum(), anyPageSize())
        ).thenReturn(PageResult.of(emptyList(), 0L, 1L, 20L))

        service.pageMatrix(1L, null, null, 1L, 20L)
        service.pageMatrix(1L, 0, null, 1L, 20L)
        service.pageMatrix(1L, 9999, null, 1L, 20L)

        val captor = ArgumentCaptor.forClass(LocalDateTime::class.java)
        Mockito.verify(repository, Mockito.times(3))
            .pagePermissionUsageMatrix(Mockito.eq(1L), captor.capture() ?: LocalDateTime.now(), anyStatus(), anyPageNum(), anyPageSize())
        val windows = captor.allValues.map { java.time.Duration.between(it, LocalDateTime.now()).toDays() }
        assertEquals(30L, windows[0], "缺省窗口 30 天")
        assertEquals(1L, windows[1], "下限 1 天")
        assertEquals(365L, windows[2], "上限 365 天")
    }

    @Test
    fun `analysis requires ai configured`() {
        val off = RoleMiningService(repository, llmChatClient, LlmProperties(enabled = false, apiKey = ""))
        assertThrows(ProblemException::class.java) { off.slimmingAnalysis(1L, 30) }
        Mockito.verifyNoInteractions(repository, llmChatClient)
    }

    @Test
    fun `empty matrix rejected before llm`() {
        Mockito.`when`(repository.listPermissionUsageMatrix(Mockito.eq(1L), anySince())).thenReturn(emptyList())
        assertThrows(ProblemException::class.java) { service.slimmingAnalysis(1L, 30) }
        Mockito.verifyNoInteractions(llmChatClient)
    }

    @Test
    fun `analysis clamps llm references per role scope`() {
        val since = LocalDateTime.now().minusDays(30)
        // 同一权限码 p_shared：finance（从未使用）与 ops（活跃）状态不同
        val rows = listOf(
            matrix("finance", "p_never", totalUseCount = 0L),
            matrix("finance", "p_shared", totalUseCount = 0L),
            matrix("ops", "p_shared", totalUseCount = 9L, lastUsedAt = since.plusDays(1)),
        )
        Mockito.`when`(repository.listPermissionUsageMatrix(Mockito.eq(1L), anySince())).thenReturn(rows)
        val llmJson = """
            {"summary":"finance 需要瘦身","recommendations":[
              {"role_code":"finance","verdict":"TRIM","unused_codes":["p_never","p_shared"],"borderline_codes":[],"rationale":"两项从未使用"},
              {"role_code":"ops","verdict":"TRIM","unused_codes":["p_shared"],"borderline_codes":[],"rationale":"p_shared 活跃，引用应被过滤"}]}
        """.trimIndent()
        Mockito.`when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(llmJson))

        val resp = service.slimmingAnalysis(1L, 30)

        assertEquals("GENERATED", resp.status)
        assertEquals(2, resp.consideredRoles)
        assertFalse2(resp.truncated)
        val finance = resp.recommendations.first { it.roleCode == "finance" }
        assertEquals("TRIM", finance.verdict)
        assertEquals(listOf("p_never", "p_shared"), finance.unusedPermissions.map { it.code })
        assertEquals("权限-p_never", finance.unusedPermissions.first().name)
        assertEquals(3, finance.holderCount)
        val ops = resp.recommendations.first { it.roleCode == "ops" }
        assertTrue(ops.unusedPermissions.isEmpty(), "ops 的 p_shared 活跃，不应进 unused")
        assertEquals("ops", resp.recommendations.last().roleCode)
    }

    private fun assertFalse2(v: Boolean) = assertTrue(!v, "未超帽不应 truncated")

    @Test
    fun `matrix truncated beyond cap`() {
        val rows = List(RoleMiningService.MAX_ROWS + 1) { i -> matrix("r", "p$i") }
        Mockito.`when`(repository.listPermissionUsageMatrix(Mockito.eq(1L), anySince())).thenReturn(rows)
        Mockito.`when`(llmChatClient.complete(anyRequest())).thenReturn(
            LlmChatResponse("""{"summary":"s","recommendations":[]}""")
        )

        val resp = service.slimmingAnalysis(1L, 30)

        assertTrue(resp.truncated)
        assertEquals(RoleMiningService.MAX_ROWS, resp.consideredRows)
        assertEquals(1, resp.consideredRoles)
    }

    @Test
    fun `llm failure retried once then ai error`() {
        val rows = listOf(matrix("r", "p"))
        Mockito.`when`(repository.listPermissionUsageMatrix(Mockito.eq(1L), anySince())).thenReturn(rows)
        Mockito.`when`(llmChatClient.complete(anyRequest()))
            .thenThrow(RuntimeException("上游超时"))
            .thenThrow(RuntimeException("仍失败"))

        val ex = assertThrows(ProblemException::class.java) { service.slimmingAnalysis(1L, 30) }

        assertTrue(ex.message?.contains("仍失败") == true)
        Mockito.verify(llmChatClient, Mockito.times(2)).complete(anyRequest())
    }

    @Test
    fun `prompt contains digest facts`() {
        val rows = listOf(
            matrix("finance", "p_never", totalUseCount = 0L, holderCount = 5),
            matrix("finance", "p_dormant", totalUseCount = 4L, lastUsedAt = LocalDateTime.now().minusDays(60)),
        )
        Mockito.`when`(repository.listPermissionUsageMatrix(Mockito.eq(1L), anySince())).thenReturn(rows)
        Mockito.`when`(llmChatClient.complete(anyRequest())).thenReturn(
            LlmChatResponse("""{"summary":"s","recommendations":[]}""")
        )
        service.slimmingAnalysis(1L, 30)

        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        Mockito.verify(llmChatClient).complete(captor.capture() ?: LlmChatRequest(system = "", user = ""))
        val user = captor.value.user
        assertTrue(user.contains("\"role_code\":\"finance\""))
        assertTrue(user.contains("\"holder_count\":5"))
        assertTrue(user.contains("\"usage_status\":\"never_used\""))
        assertTrue(user.contains("\"usage_status\":\"dormant\""))
        assertTrue(user.contains("last_used_days_ago"))
    }

    private fun anyRequest(): LlmChatRequest = Mockito.any() ?: LlmChatRequest(system = "", user = "")
}
