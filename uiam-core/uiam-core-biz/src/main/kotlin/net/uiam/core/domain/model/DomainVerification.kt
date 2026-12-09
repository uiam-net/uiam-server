package net.uiam.core.domain.model

import java.time.LocalDateTime

/**
 * 域名验证记录实体
 *
 * @author UIAM Team
 * @since 2026-02-10
 */
data class DomainVerification(
    /**
     * 主键ID
     */
    val id: String,

    /**
     * 租户ID
     */
    val tenantId: String,

    /**
     * 待验证的域名
     */
    val domain: String,

    /**
     * 验证Token（用于DNS TXT记录验证）
     */
    val verificationToken: String,

    /**
     * 是否已验证
     */
    val verified: Boolean = false,

    /**
     * 过期时间
     */
    val expiresAt: LocalDateTime,

    /**
     * 创建时间
     */
    val createdAt: LocalDateTime = LocalDateTime.now(),
)
