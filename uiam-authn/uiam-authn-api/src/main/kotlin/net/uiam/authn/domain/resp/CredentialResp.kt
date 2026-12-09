package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

/**
 * 认证凭证响应
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
data class CredentialResp(
    /** 主键ID */
    val id: String?,
    /** 内部主键ID */
    @field:JsonIgnore
    val internalId: Long? = null,
    /** 关联的成员ID */
    val membershipId: String?,
    /** 内部成员ID */
    @field:JsonIgnore
    val internalMembershipId: Long? = null,
    /** 租户ID */
    val tenantId: String?,
    /** 内部租户ID */
    @field:JsonIgnore
    val internalTenantId: Long? = null,
    /** 凭证作用域：GLOBAL / TENANT / EXTERNAL */
    val scopeType: String?,
    /** 凭证类型：PASSWORD / TOTP / SMS / EMAIL / WEBAUTHN / SOCIAL / LDAP / SAML */
    val credentialType: String?,
    /** 凭证标识 */
    val identifier: String?,
    /** 是否为该类型的主凭证 */
    val isPrimary: Boolean?,
    /** 凭证过期时间 */
    val expiresAt: OffsetDateTime?,
    /** 最后使用时间 */
    val lastUsedAt: OffsetDateTime?,
    /** 状态：1=正常, 0=已禁用, 2=已过期, 3=已撤销 */
    val status: Int?,
    /** 创建时间 */
    val createdAt: OffsetDateTime?,
    /** 更新时间 */
    val updatedAt: OffsetDateTime?
)
