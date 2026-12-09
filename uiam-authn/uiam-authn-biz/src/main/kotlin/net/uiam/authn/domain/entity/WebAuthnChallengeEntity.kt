package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * WebAuthn 挑战实体
 *
 * 用于注册和登录流程的挑战存储
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class WebAuthnChallengeEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 挑战值 */
    var challenge: String? = null,

    /** 用户ID */
    var userId: Long? = null,

    /** 是否需要用户验证 */
    var userVerification: Boolean = false,

    /** 超时时间（秒） */
    var timeoutSeconds: Int = 300,

    /** 过期时间 */
    var expiresAt: OffsetDateTime? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null
) {
    companion object {
        /** 默认超时时间（秒） */
        const val DEFAULT_TIMEOUT_SECONDS = 300

        /** 挑战默认有效期（秒） */
        const val DEFAULT_EXPIRES_SECONDS = 300
    }

    /**
     * 检查挑战是否已过期
     */
    fun isExpired(): Boolean {
        return expiresAt?.isBefore(OffsetDateTime.now()) ?: true
    }
}
