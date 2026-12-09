package net.uiam.core.service.security

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.Mockito.verify
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import java.time.Duration
import java.time.OffsetDateTime

/**
 * [MembershipStatusGuard] 单测（integration-scenarios 018）：
 * Redis 缓存命中不查库、禁用/删除成员判不可用、evict 主动失效、Redis 故障降级直查 DB。
 */
class MembershipStatusGuardTest {

    private val membershipRepository = mock(MembershipRepository::class.java)
    private val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, String>
    private val valueOps = mock(ValueOperations::class.java) as ValueOperations<String, String>

    private lateinit var guard: MembershipStatusGuard

    @BeforeEach
    fun setUp() {
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
        guard = MembershipStatusGuard(membershipRepository, redisTemplate)
    }

    private fun membership(status: Int, deleted: Boolean = false): MembershipEntity =
        MembershipEntity(
            id = 10L,
            uuid = "m-10",
            tenantId = 1L,
            username = "alice",
            status = status,
            deletedAt = if (deleted) OffsetDateTime.now() else null
        )

    @Test
    fun `active membership reports active and caches result`() {
        `when`(membershipRepository.findMembershipById(10L)).thenReturn(membership(status = 1))
        `when`(valueOps.get("membership:status:10")).thenReturn(null)

        assertTrue(guard.isActive(10L))
        verify(valueOps).set(anyString(), anyString(), any(Duration::class.java))
    }

    @Test
    fun `cached inactive short-circuits without hitting database`() {
        `when`(valueOps.get("membership:status:10")).thenReturn("0")

        assertFalse(guard.isActive(10L))
        verify(membershipRepository, Mockito.never()).findMembershipById(anyLong())
    }

    @Test
    fun `disabled membership is inactive`() {
        `when`(membershipRepository.findMembershipById(10L)).thenReturn(membership(status = 0))
        `when`(valueOps.get("membership:status:10")).thenReturn(null)

        assertFalse(guard.isActive(10L))
    }

    @Test
    fun `soft-deleted membership is inactive`() {
        `when`(membershipRepository.findMembershipById(10L)).thenReturn(membership(status = 1, deleted = true))
        `when`(valueOps.get("membership:status:10")).thenReturn(null)

        assertFalse(guard.isActive(10L))
    }

    @Test
    fun `missing membership is inactive`() {
        `when`(membershipRepository.findMembershipById(10L)).thenReturn(null)
        `when`(valueOps.get("membership:status:10")).thenReturn(null)

        assertFalse(guard.isActive(10L))
    }

    @Test
    fun `requireActive throws MembershipSuspendedException when inactive`() {
        `when`(valueOps.get("membership:status:10")).thenReturn("0")

        assertThrows<MembershipSuspendedException> { guard.requireActive(10L) }
    }

    @Test
    fun `evict removes cache entry`() {
        guard.evict(10L)

        verify(redisTemplate).delete("membership:status:10")
    }

    @Test
    fun `redis outage degrades to direct database lookup`() {
        `when`(redisTemplate.opsForValue()).thenThrow(RuntimeException("redis down"))
        `when`(membershipRepository.findMembershipById(10L)).thenReturn(membership(status = 1))

        assertTrue(guard.isActive(10L), "Redis 故障不应影响正确性，只影响缓存")
    }
}
