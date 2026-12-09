package net.uiam.protocol.model

import java.time.LocalDateTime

/**
 * 令牌信息
 *
 * @author UIAM Team
 */
data class TokenInfo(
    /**
     * 令牌值
     */
    val token: String,

    /**
     * 用户 ID
     */
    val userId: Long,

    /**
     * 用户名
     */
    val username: String,

    /**
     * 过期时间
     */
    val expiresAt: LocalDateTime,

    /**
     * Scope
     */
    val scope: String? = null,

    /**
     * 创建时间
     */
    val createdAt: LocalDateTime = LocalDateTime.now()
) {
    /**
     * 检查令牌是否过期
     */
    fun isExpired(): Boolean {
        return expiresAt.isBefore(LocalDateTime.now())
    }
}
