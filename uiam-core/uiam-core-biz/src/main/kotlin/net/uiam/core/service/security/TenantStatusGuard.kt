package net.uiam.core.service.security

import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Component
import net.uiam.core.repository.TenantRepository
import java.time.Duration
import java.time.OffsetDateTime

/**
 * 租户状态守卫（integration-scenarios 062）。
 *
 * 目标：租户停用/过期后，存量 token 在 SLA（≤60s）内全部断流——不做按租户
 * token 枚举/批量拉黑（access token 不可枚举），而是让每条认证通道在关键点
 * 查一次租户状态，结果经 Redis 缓存（`tenant:status:{id}`，TTL 60s）：
 * 停用最迟 60 秒后对所有持有者可见。
 *
 * 接入点：
 * - JWT authorities 转换器（存量 access token 的每次请求）
 * - client_credentials / refresh_token 签发包装器（换新 token 的通道）
 *
 * 缓存语义：Redis 不可用时降级直查 DB（守卫只挡"多查库"，不挡正确性）。
 *
 * @author UIAM Team
 */
@Component
open class TenantStatusGuard(
    private val tenantRepository: TenantRepository,
    private val redisTemplate: RedisTemplate<String, String>
) {

    private val log = LoggerFactory.getLogger(TenantStatusGuard::class.java)

    companion object {
        private const val KEY_PREFIX = "tenant:status:"
        private const val ACTIVE = "1"
        private const val INACTIVE = "0"

        /** 状态缓存 TTL：停用生效 SLA 的上界 */
        val STATUS_TTL: Duration = Duration.ofSeconds(60)
    }

    /**
     * 租户当前是否可用（status=1 且未过期）。
     * 租户不存在视为不可用（防"删租户后 token 继续有效"）。
     */
    open fun isActive(tenantId: Long): Boolean {
        val cached = readCache(tenantId)
        if (cached != null) {
            return cached
        }

        val active = isTenantActiveInDb(tenantId)
        writeCache(tenantId, active)
        return active
    }

    /**
     * 断言租户可用，不可用抛 [TenantSuspendedException]（401 语义），
     * 由调用方转成各通道的认证失败响应。
     */
    open fun requireActive(tenantId: Long) {
        if (!isActive(tenantId)) {
            throw TenantSuspendedException(tenantId)
        }
    }

    /** 停用/恢复租户后主动失效缓存，让断流/恢复即时生效 */
    open fun evict(tenantId: Long) {
        runCatching { redisTemplate.delete("$KEY_PREFIX$tenantId") }
            .onFailure { log.debug("tenant status cache evict failed (non-fatal): {}", it.message) }
    }

    /**
     * 租户状态变更事件（停用/恢复/过期转换）→ 即时失效缓存：
     * 恢复（activate）立即放行；停用的断流仍受 TTL 上界 60s 保护。
     */
    @org.springframework.context.event.EventListener
    open fun onTenantStatusChanged(event: net.uiam.core.domain.event.TenantStatusChangedEvent) {
        evict(event.tenantId)
        log.info("Tenant status cache evicted on change: tenantId={}", event.tenantId)
    }

    private fun isTenantActiveInDb(tenantId: Long): Boolean {
        val tenant = tenantRepository.findTenantById(tenantId) ?: return false
        if (tenant.status != 1) return false
        val expireTime = tenant.expireTime ?: return true
        return expireTime.isAfter(OffsetDateTime.now())
    }

    private fun readCache(tenantId: Long): Boolean? = runCatching {
        when (redisTemplate.opsForValue().get("$KEY_PREFIX$tenantId")) {
            ACTIVE -> true
            INACTIVE -> false
            else -> null
        }
    }.getOrNull()

    private fun writeCache(tenantId: Long, active: Boolean) {
        runCatching {
            redisTemplate.opsForValue()
                .set("$KEY_PREFIX$tenantId", if (active) ACTIVE else INACTIVE, STATUS_TTL)
        }.onFailure { log.debug("tenant status cache write failed (non-fatal): {}", it.message) }
    }
}

/**
 * 租户已停用/过期/删除：持有该租户 token 的主体一律拒绝（401）。
 */
class TenantSuspendedException(tenantId: Long) :
    RuntimeException("Tenant is suspended or expired: $tenantId")
