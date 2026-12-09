package net.uiam.core.domain.model

import java.time.LocalDateTime

/**
 * 租户自定义域名实体
 *
 * @author UIAM Team
 * @since 2026-02-10
 */
data class TenantDomain(
    /**
     * 主键ID
     */
    val id: String,

    /**
     * 租户ID
     */
    val tenantId: String,

    /**
     * 自定义域名
     */
    val domain: String,

    /**
     * 是否已验证域名所有权
     */
    val verified: Boolean = false,

    /**
     * 是否启用SSL
     */
    val sslEnabled: Boolean = false,

    /**
     * SSL证书内容
     */
    val sslCert: String? = null,

    /**
     * SSL私钥内容
     */
    val sslKey: String? = null,

    /**
     * 创建时间
     */
    val createdAt: LocalDateTime = LocalDateTime.now(),

    /**
     * 更新时间
     */
    val updatedAt: LocalDateTime = LocalDateTime.now(),

    /**
     * 创建人
     */
    val createdBy: String? = null,

    /**
     * 更新人
     */
    val updatedBy: String? = null,
)
