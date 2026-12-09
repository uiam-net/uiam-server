package net.uiam.core.service.security

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.Mockito.verify
import org.mockito.Mockito.anyString
import org.mockito.Mockito.anyLong
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import net.uiam.core.domain.event.TenantStatusChangedEvent
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.repository.TenantRepository
import java.time.OffsetDateTime

/**
 * [TenantStatusGuard] 单测（integration-scenarios 062）：
 * Redis 缓存命中不查库、停用/过期/删除租户判不可用、状态变更事件即时失效缓存。
 */
class TenantStatusGuardTest {

    private val tenantRepository = mock(TenantRepository::class.java)
    private val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, String>
    private val valueOps = mock(ValueOperations::class.java) as ValueOperations<String, String>

    private lateinit var guard: TenantStatusGuard

    @BeforeEach
    fun setUp() {
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        guard = TenantStatusGuard(tenantRepository, redisTemplate)
    }

    private fun tenant(status: Int, expireTime: OffsetDateTime? = null): TenantEntity =
        TenantEntity(id = 10L, uuid = "t-10", code = "crm-1001", name = "CRM", status = status, expireTime = expireTime)

    @Test
    fun `active tenant reports active and caches result`() {
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant(status = 1))
        `when`(valueOps.get("tenant:status:10")).thenReturn(null)

        assertTrue(guard.isActive(10L))
        verify(valueOps).set(anyString(), anyString(), org.mockito.ArgumentMatchers.any(java.time.Duration::class.java))
    }

    @Test
    fun `cached inactive short-circuits without hitting database`() {
        `when`(valueOps.get("tenant:status:10")).thenReturn("0")

        assertFalse(guard.isActive(10L))
        verify(tenantRepository, org.mockito.Mockito.never()).findTenantById(anyLong())
    }

    @Test
    fun `suspended tenant is inactive`() {
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant(status = 0))
        `when`(valueOps.get("tenant:status:10")).thenReturn(null)

        assertFalse(guard.isActive(10L))
    }

    @Test
    fun `expired tenant is inactive`() {
        `when`(tenantRepository.findTenantById(10L))
            .thenReturn(tenant(status = 1, expireTime = OffsetDateTime.now().minusMinutes(1)))
        `when`(valueOps.get("tenant:status:10")).thenReturn(null)

        assertFalse(guard.isActive(10L))
    }

    @Test
    fun `missing tenant is inactive`() {
        `when`(tenantRepository.findTenantById(10L)).thenReturn(null)
        `when`(valueOps.get("tenant:status:10")).thenReturn(null)

        assertFalse(guard.isActive(10L))
    }

    @Test
    fun `requireActive throws TenantSuspendedException when inactive`() {
        `when`(valueOps.get("tenant:status:10")).thenReturn("0")

        assert(
            org.junit.jupiter.api.assertThrows<TenantSuspendedException> { guard.requireActive(10L) }
                .message!!.contains("suspended")
        )
    }

    @Test
    fun `status change event evicts cache entry`() {
        guard.onTenantStatusChanged(
            TenantStatusChangedEvent(
                tenantId = 10L, tenantCode = "crm-1001", tenantName = "CRM",
                fromStatus = 1, toStatus = 0
            )
        )

        verify(redisTemplate).delete("tenant:status:10")
    }

    @Test
    fun `redis outage degrades to direct database lookup`() {
        `when`(redisTemplate.opsForValue()).thenThrow(RuntimeException("redis down"))
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant(status = 1))

        assertTrue(guard.isActive(10L), "Redis 故障不应影响正确性，只影响缓存")
    }
}
