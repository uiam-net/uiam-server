package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * 一次性令牌实体（Magic Link 登录 / 邮箱验证 / 邀请 等通用场景）
 *
 * @author UIAM Team
 */
data class OneTimeTokenEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    /** 令牌值（不透明随机串；存储时建议哈希，本字段存储 SHA-256 哈希后的值） */
    var token: String? = null,
    /** magic_link / email_verify / invite */
    var purpose: String = "magic_link",
    /** 联系方式（邮箱/手机号） */
    var contact: String? = null,
    var identityId: Long? = null,
    /** 上下文（JSON，携带额外信息如 spaceId、role 等） */
    var context: String? = null,
    /** pending / accepted / expired / revoked */
    var status: String = "pending",
    var expiresAt: OffsetDateTime? = null,
    var consumedAt: OffsetDateTime? = null,
    var consumedIp: String? = null,
    var consumedUserAgent: String? = null,
    var createdAt: OffsetDateTime? = null
)
