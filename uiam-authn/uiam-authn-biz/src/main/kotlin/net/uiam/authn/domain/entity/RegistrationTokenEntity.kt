package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * RFC 7591 初始访问令牌实体（S091 动态客户端注册）
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
data class RegistrationTokenEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    /** 令牌用途标签 */
    var name: String? = null,
    /** SHA-256 十六进制哈希（明文 rt- 令牌仅签发响应返回一次） */
    var tokenHash: String? = null,
    /** 允许申请的 scope 白名单（JSON 数组字符串，NULL=平台默认集） */
    var allowedScopes: String? = null,
    /** 1=有效, 0=已吊销 */
    var status: Int = 1,
    /** 最大使用次数（-1=不限） */
    var maxUses: Int = 10,
    var useCount: Int = 0,
    var expiresAt: OffsetDateTime? = null,
    var createdBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null
)
