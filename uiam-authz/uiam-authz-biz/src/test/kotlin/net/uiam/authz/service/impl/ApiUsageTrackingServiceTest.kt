package net.uiam.authz.service.impl

import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import net.uiam.authz.config.ApiUsageProperties
import net.uiam.authz.repository.ApiUsageRepository
import java.time.LocalDateTime

/**
 * API 使用埋点服务单测（纯 Mockito，不连库）。
 *
 * 覆盖：开关短路、前缀白名单、模板化传递、节流窗口（窗口内挡、窗口外放）、
 * 不同端点不共享窗口、仓储异常吞掉不影响流程。
 */
class ApiUsageTrackingServiceTest {

    private val repository: ApiUsageRepository = mock(ApiUsageRepository::class.java)
    private val props = ApiUsageProperties(enabled = true, throttleSeconds = 3600)
    private val service = ApiUsageTrackingService(repository, props)

    // Mockito 5 对引用类型返回 null —— 非空参数位置 elvis 占位（同 AuditNaturalQueryServiceTest 裁定）
    private fun anyLdt(): LocalDateTime = any() ?: LocalDateTime.now()
    private fun anyL(): Long = org.mockito.ArgumentMatchers.anyLong()
    private fun anyStr(): String = any() ?: ""

    @Test
    fun `records first sample with normalized path`() {
        `when`(repository.recordUsage(anyL(), anyL(), anyStr(), anyStr(), anyLdt())).thenReturn(true)

        service.recordAsync(1L, 2L, "GET", "/admv1/users/123", nowMillis = 1_000_000)

        verify(repository).recordUsage(eq(1L) ?: 1L, eq(2L) ?: 2L, eq("GET") ?: "GET", eq("/admv1/users/{id}") ?: "", anyLdt())
    }

    @Test
    fun `throttles repeat calls within window then admits after window`() {
        `when`(repository.recordUsage(anyL(), anyL(), anyStr(), anyStr(), anyLdt())).thenReturn(true)

        val window = props.throttleSeconds * 1000
        val t0 = 1_000_000L
        service.recordAsync(1L, 2L, "GET", "/admv1/users", nowMillis = t0)
        service.recordAsync(1L, 2L, "GET", "/admv1/users", nowMillis = t0 + 1_000)
        service.recordAsync(1L, 2L, "GET", "/admv1/users", nowMillis = t0 + window + 1)

        verify(repository, times(2)).recordUsage(anyL(), anyL(), anyStr(), anyStr(), anyLdt())
    }

    @Test
    fun `different endpoints do not share throttle window`() {
        `when`(repository.recordUsage(anyL(), anyL(), anyStr(), anyStr(), anyLdt())).thenReturn(true)

        val t0 = 1_000_000L
        service.recordAsync(1L, 2L, "GET", "/admv1/users", nowMillis = t0)
        service.recordAsync(1L, 2L, "POST", "/admv1/users", nowMillis = t0)

        verify(repository, times(2)).recordUsage(anyL(), anyL(), anyStr(), anyStr(), anyLdt())
    }

    @Test
    fun `disabled switch short circuits without repository access`() {
        val disabled = ApiUsageTrackingService(repository, ApiUsageProperties(enabled = false))

        disabled.recordAsync(1L, 2L, "GET", "/admv1/users")

        verify(repository, never()).recordUsage(anyL(), anyL(), anyStr(), anyStr(), anyLdt())
    }

    @Test
    fun `path outside prefix whitelist is not recorded`() {
        service.recordAsync(1L, 2L, "GET", "/actuator/health")

        verify(repository, never()).recordUsage(anyL(), anyL(), anyStr(), anyStr(), anyLdt())
    }

    @Test
    fun `repository failure is swallowed`() {
        `when`(repository.recordUsage(anyL(), anyL(), anyStr(), anyStr(), anyLdt()))
            .thenThrow(RuntimeException("db down"))

        // 不抛异常即通过（埋点可丢语义）
        service.recordAsync(1L, 2L, "GET", "/admv1/users")
    }
}
