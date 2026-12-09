package net.uiam.authn.service.impl

import net.uiam.authn.domain.entity.OneTimeTokenEntity
import net.uiam.authn.repository.OneTimeTokenRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.common.util.encrypt.DigestUtils
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.Duration
import java.time.LocalDateTime
import java.time.OffsetDateTime

/**
 * 一次性令牌 Service（Magic Link / 邮箱验证 / 邀请）
 *
 * 安全设计：
 * - 令牌为 32 字节随机串，Base64url 编码后返回给调用方（仅出现一次）
 * - DB 中只存 SHA-256 哈希（不可逆），即使库泄漏也无法直接复用
 * - 消费使用原子 UPDATE（status=pending → accepted），并发安全
 * - 过期令牌通过 markExpired 批量清理
 *
 * @author UIAM Team
 */
@Service
open class OneTimeTokenServiceImpl(
    private val repository: OneTimeTokenRepository
) {
    private val logger = LoggerFactory.getLogger(OneTimeTokenServiceImpl::class.java)

    /**
     * 创建一次性令牌。
     *
     * @param purpose 用途
     * @param contact 联系方式（邮箱/手机）
     * @param identityId 关联身份（可空）
     * @param ttl 有效期（默认 15 分钟）
     * @param contextJson 上下文 JSON
     * @return 明文令牌（仅此一次返回，调用方需立即下发邮件/短信）
     */
    @Transactional
    open fun create(
        purpose: String,
        contact: String,
        identityId: Long? = null,
        ttl: Duration = Duration.ofMinutes(15),
        contextJson: String? = null,
        rateLimitPerHour: Int = 5
    ): OneTimeTokenResult {
        // 限流：同一 contact + purpose 每小时最多 N 次
        val hourAgo = LocalDateTime.now().minusHours(1)
        val recentCount = repository.countPendingInPeriod(contact, purpose, hourAgo)
        throwError(recentCount >= rateLimitPerHour, ErrorCodeEnum.RATE_LIMIT_EXCEEDED,
            "请求过于频繁，请稍后再试")

        val tenantId = RequestContext.getTenantId() ?: 0L
        // 生成 32 字节随机串；DB 仅存 SHA-256 哈希
        val plainToken = DigestUtils.generateRandomToken(32)
        val tokenHash = DigestUtils.sha256Hex(plainToken)

        val entity = OneTimeTokenEntity(
            tenantId = tenantId,
            token = tokenHash,
            purpose = purpose,
            contact = contact,
            identityId = identityId,
            context = contextJson,
            status = "pending",
            expiresAt = OffsetDateTime.now().plus(ttl)
        )
        repository.insert(entity)
        logger.info("一次性令牌已创建 purpose={} contact={} tenantId={}", purpose, contact, tenantId)
        return OneTimeTokenResult(
            plainToken = plainToken,
            tokenHash = tokenHash,
            uuid = entity.uuid!!,
            expiresAt = entity.expiresAt!!
        )
    }

    /**
     * 消费令牌（原子操作）。成功返回令牌实体。
     *
     * 校验：存在 → 状态 pending → 未过期 → 原子消费。
     */
    @Transactional
    open fun consume(plainToken: String, purpose: String? = null, consumedIp: String? = null, userAgent: String? = null): OneTimeTokenEntity {
        val tokenHash = DigestUtils.sha256Hex(plainToken)
        val entity = repository.findByToken(tokenHash)
            ?: throwError(ErrorCodeEnum.ONE_TIME_TOKEN_INVALID, "令牌无效")
        // 用途校验
        if (purpose != null && entity.purpose != purpose) {
            throwError(ErrorCodeEnum.ONE_TIME_TOKEN_INVALID, "令牌用途不匹配")
        }
        when (entity.status) {
            "accepted" -> throwError(ErrorCodeEnum.ONE_TIME_TOKEN_CONSUMED)
            "revoked" -> throwError(ErrorCodeEnum.ONE_TIME_TOKEN_REVOKED)
            "expired" -> throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED)
            "pending" -> {
                val now = OffsetDateTime.now()
                // 二次校验：过期则置为 expired
                if (entity.expiresAt != null && entity.expiresAt!!.isBefore(now)) {
                    throwError(ErrorCodeEnum.ONE_TIME_TOKEN_EXPIRED)
                }
                val affected = repository.consumeAtomic(entity.id!!, now, consumedIp, userAgent)
                throwError(affected == 0, ErrorCodeEnum.ONE_TIME_TOKEN_CONSUMED, "令牌已被使用")
            }
            else -> throwError(ErrorCodeEnum.ONE_TIME_TOKEN_INVALID)
        }
        return entity
    }

    /** 查询令牌（管理/调试） */
    open fun findByUuid(uuid: String): OneTimeTokenEntity =
        repository.findByUuid(uuid) ?: throwError(ErrorCodeEnum.ONE_TIME_TOKEN_INVALID)

    /** 撤销令牌 */
    @Transactional
    open fun revoke(uuid: String): Int {
        val entity = findByUuid(uuid)
        return repository.revoke(entity.id!!)
    }

    /** 清理已过期的 pending 令牌（定时任务调用） */
    @Transactional
    open fun sweepExpired(): Int {
        val swept = repository.markExpired(LocalDateTime.now())
        if (swept > 0) logger.info("清理过期一次性令牌 count={}", swept)
        return swept
    }
}

data class OneTimeTokenResult(
    val plainToken: String,
    val tokenHash: String,
    val uuid: String,
    val expiresAt: OffsetDateTime
)
