package net.uiam.core.service.security

import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Component
import net.uiam.core.repository.MembershipRepository
import java.time.Duration
import java.time.OffsetDateTime

/**
 * Membership 状态守卫（integration-scenarios 018）。
 *
 * 与 [TenantStatusGuard] 同款"状态检查 + Redis 缓存"模式：成员禁用/离职后，
 * 存量 JWT 不做按主体枚举拉黑，而是校验链关键点查一次 membership 状态，
 * 结果缓存 `membership:status:{id}`（TTL 60s）——禁用最迟 60s 后对所有
 * 持有者可见（禁用操作同时删授权记录 + 拉黑已知 jti，双保险）。
 *
 * 覆盖人类 token（user_id/membership_id claim）与机器 token 的 SA membership。
 * Redis 故障降级直查 DB（守卫只挡多查库，不挡正确性）。
 *
 * @author UIAM Team
 */
@Component
open class MembershipStatusGuard(
    private val membershipRepository: MembershipRepository,
    private val redisTemplate: RedisTemplate<String, String>
) {

    private val log = LoggerFactory.getLogger(MembershipStatusGuard::class.java)

    companion object {
        private const val KEY_PREFIX = "membership:status:"
        private const val ACTIVE = "1"
        private const val INACTIVE = "0"

        /** 状态缓存 TTL：禁用生效 SLA 的上界 */
        val STATUS_TTL: Duration = Duration.ofSeconds(60)
    }

    /**
     * membership 当前是否可用（status=1）。
     * membership 不存在（含删除）视为不可用——防"删号后 token 继续有效"。
     */
    open fun isActive(membershipId: Long): Boolean {
        val cached = readCache(membershipId)
        if (cached != null) {
            return cached
        }

        val active = isMembershipActiveInDb(membershipId)
        writeCache(membershipId, active)
        return active
    }

    /**
     * 断言 membership 可用，不可用抛 [MembershipSuspendedException]（401 语义）。
     */
    open fun requireActive(membershipId: Long) {
        if (!isActive(membershipId)) {
            throw MembershipSuspendedException(membershipId)
        }
    }

    /** membership 状态变更（禁用/恢复/删除）后主动失效缓存 */
    open fun evict(membershipId: Long) {
        runCatching { redisTemplate.delete("$KEY_PREFIX$membershipId") }
            .onFailure { log.debug("membership status cache evict failed (non-fatal): {}", it.message) }
    }

    private fun isMembershipActiveInDb(membershipId: Long): Boolean {
        val membership = membershipRepository.findMembershipById(membershipId) ?: return false
        return membership.status == 1 && membership.deletedAt == null
    }

    private fun readCache(membershipId: Long): Boolean? = runCatching {
        when (redisTemplate.opsForValue().get("$KEY_PREFIX$membershipId")) {
            ACTIVE -> true
            INACTIVE -> false
            else -> null
        }
    }.getOrNull()

    private fun writeCache(membershipId: Long, active: Boolean) {
        runCatching {
            redisTemplate.opsForValue()
                .set("$KEY_PREFIX$membershipId", if (active) ACTIVE else INACTIVE, STATUS_TTL)
        }.onFailure { log.debug("membership status cache write failed (non-fatal): {}", it.message) }
    }
}

/**
 * 主体（membership）已禁用/删除：持有该主体 token 的请求一律拒绝（401）。
 */
class MembershipSuspendedException(membershipId: Long) :
    RuntimeException("Membership is suspended or removed: $membershipId")
