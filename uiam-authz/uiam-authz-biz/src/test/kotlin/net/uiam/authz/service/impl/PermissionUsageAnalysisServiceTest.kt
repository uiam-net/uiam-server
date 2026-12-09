package net.uiam.authz.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.same
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum
import net.uiam.authz.repository.PermissionUsageAnalysisRepository
import net.uiam.authz.repository.PermissionUsageAnalysisRepository.AnalysisRow
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Duration
import java.time.LocalDateTime

/**
 * 权限使用分析服务测试（permission-usage-analysis S5）。
 *
 * 钉死三件事：窗口钳制、非法 status 拒绝、分类口径与 SQL 下推条件一致
 * （NEVER_USED=无使用行 / ACTIVE=last_used_at>=since / DORMANT=更早）。
 */
class PermissionUsageAnalysisServiceTest {

    private val repository = Mockito.mock(PermissionUsageAnalysisRepository::class.java)
    private val service = PermissionUsageAnalysisService(repository)

    // Mockito Kotlin 空匹配器兜底（any() 在非空参数位返回 null）
    private fun anyTenantId(): Long = Mockito.any<Long>() ?: 1L
    private fun anySince(): LocalDateTime = Mockito.any<LocalDateTime>() ?: LocalDateTime.now()
    private fun anyStatus(): PermissionUsageStatusEnum? = Mockito.any<PermissionUsageStatusEnum>()
    private fun anyPageNum(): Long = Mockito.any<Long>() ?: 1L
    private fun anyPageSize(): Long = Mockito.any<Long>() ?: 20L

    private fun row(
        code: String,
        totalUseCount: Long,
        lastUsedAt: LocalDateTime?,
        roleCount: Int = 0,
    ) = AnalysisRow(
        permissionUuid = "uuid-$code",
        code = code,
        name = code,
        type = "api",
        category = "space",
        method = "GET",
        path = "/admv1/$code",
        roleCount = roleCount,
        totalUseCount = totalUseCount,
        memberCount = if (totalUseCount > 0) 2 else 0,
        activeMemberCount = 1,
        lastUsedAt = lastUsedAt,
    )

    @Test
    fun `window days clamped to 1-365 with default 30`() {
        Mockito.`when`(
            repository.pagePermissionUsageAnalysis(anyTenantId(), anySince(), anyStatus(), anyPageNum(), anyPageSize())
        ).thenReturn(PageResult.of(emptyList(), 0L, 1L, 20L))

        service.pageAnalysis(1L, null, null, 1L, 20L)
        service.pageAnalysis(1L, 0, null, 1L, 20L)
        service.pageAnalysis(1L, 9999, null, 1L, 20L)

        val captor = ArgumentCaptor.forClass(LocalDateTime::class.java)
        Mockito.verify(repository, Mockito.times(3))
            .pagePermissionUsageAnalysis(Mockito.eq(1L), captor.capture() ?: LocalDateTime.now(), anyStatus(), anyPageNum(), anyPageSize())
        val windows = captor.allValues.map { Duration.between(it, LocalDateTime.now()).toDays() }
        assertEquals(30L, windows[0], "缺省窗口应为 30 天")
        assertEquals(1L, windows[1], "下限应钳到 1 天")
        assertEquals(365L, windows[2], "上限应钳到 365 天")
    }

    @Test
    fun `invalid status is rejected before repository`() {
        val ex = assertThrows(ProblemException::class.java) {
            service.pageAnalysis(1L, 30, "SLEEPING", 1L, 20L)
        }
        assertTrue(ex.message?.contains("SLEEPING") == true || ex.message?.contains("状态") == true)
        Mockito.verifyNoInteractions(repository)
    }

    @Test
    fun `status accepts case-insensitive canonical codes`() {
        Mockito.`when`(
            repository.pagePermissionUsageAnalysis(anyTenantId(), anySince(), anyStatus(), anyPageNum(), anyPageSize())
        ).thenReturn(PageResult.of(emptyList(), 0L, 1L, 20L))

        service.pageAnalysis(1L, 30, " dormant ", 1L, 20L)

        Mockito.verify(repository).pagePermissionUsageAnalysis(
            Mockito.eq(1L), anySince(), same(PermissionUsageStatusEnum.DORMANT) ?: PermissionUsageStatusEnum.DORMANT, anyPageNum(), anyPageSize()
        )
    }

    @Test
    fun `classification matches sql pushed-down conditions`() {
        val since = LocalDateTime.now().minusDays(30)
        val rows = listOf(
            row("never", 0L, null),                              // 无使用行 → NEVER_USED
            row("active", 5L, since.plusHours(1)),               // last_used_at >= since → ACTIVE
            row("dormant", 5L, since.minusHours(1)),             // last_used_at < since → DORMANT
        )
        Mockito.`when`(
            repository.pagePermissionUsageAnalysis(anyTenantId(), anySince(), anyStatus(), anyPageNum(), anyPageSize())
        ).thenReturn(PageResult.of(rows, 3L, 1L, 20L))

        val page = service.pageAnalysis(1L, 30, null, 1L, 20L)

        assertEquals(3, page.data.size)
        assertEquals("NEVER_USED", page.data[0].usageStatus)
        assertEquals("ACTIVE", page.data[1].usageStatus)
        assertEquals("DORMANT", page.data[2].usageStatus)
        // 行透传：聚合值与自标识键完整
        assertEquals("uuid-never", page.data[0].permissionUuid)
        assertEquals(0L, page.data[0].totalUseCount)
        assertEquals(5L, page.data[2].totalUseCount)
        assertEquals(3L, page.pagination.total)
    }

    @Test
    fun `summary aggregates statuses and unattributed count`() {
        val since = LocalDateTime.now().minusDays(30)
        Mockito.`when`(repository.listPermissionUsageAnalysis(Mockito.eq(1L), anySince())).thenReturn(
            listOf(
                row("never", 0L, null, roleCount = 4),
                row("active", 9L, since.plusDays(1)),
                row("active2", 3L, since.plusDays(2)),
                row("dormant", 7L, since.minusDays(10)),
            )
        )
        Mockito.`when`(repository.countUnattributedEndpoints(Mockito.eq(1L))).thenReturn(6)

        val summary = service.summary(1L, 30)

        assertEquals(30, summary.windowDays)
        assertEquals(4, summary.boundPermissionCount)
        assertEquals(2, summary.activeCount)
        assertEquals(1, summary.dormantCount)
        assertEquals(1, summary.neverUsedCount)
        assertEquals(6, summary.unattributedEndpointCount)
    }

    @Test
    fun `summary clamps window days the same way`() {
        Mockito.`when`(repository.listPermissionUsageAnalysis(Mockito.eq(1L), anySince())).thenReturn(emptyList())
        Mockito.`when`(repository.countUnattributedEndpoints(Mockito.eq(1L))).thenReturn(0)

        val summary = service.summary(1L, 0)

        assertEquals(1, summary.windowDays)
        val captor = ArgumentCaptor.forClass(LocalDateTime::class.java)
        Mockito.verify(repository).listPermissionUsageAnalysis(Mockito.eq(1L), captor.capture() ?: LocalDateTime.now())
        val window = Duration.between(captor.value, LocalDateTime.now())
        assertTrue(window.toDays() == 1L, "窗口应按钳制后的天数计算")
    }
}
