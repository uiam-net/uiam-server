package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * 认证凭证实体
 *
 * 支持多种凭证类型和作用域
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
data class CredentialEntity(
    /**
     * 主键ID
     */
    var id: Long? = null,

    /**
     * 对外 UUID
     */
    var uuid: String? = null,

    /**
     * 关联的成员ID
     */
    var membershipId: Long? = null,

    /**
     * 租户ID（用于租户级凭证，如租户密码）
     */
    var tenantId: Long? = null,

    /**
     * 凭证作用域：GLOBAL=全局凭证, TENANT=租户级凭证, EXTERNAL=外部IdP凭证
     */
    var scopeType: String? = "GLOBAL",

    /**
     * 凭证类型：PASSWORD=密码, TOTP=动态口令, SMS=短信, EMAIL=邮箱, WEBAUTHN=WebAuthn, SOCIAL=社交登录, LDAP=LDAP, SAML=SAML
     */
    var credentialType: String? = null,

    /**
     * 凭证标识（如用于密码凭证的 username，用于社交登录的 provider_user_id）
     */
    var identifier: String? = null,

    /**
     * 凭证密钥的哈希值（如 BCrypt 密码哈希）
     */
    var secretHash: String? = null,

    /**
     * 凭证元数据（JSON 格式，如 WebAuthn credential data, TOTP secret）
     */
    var secretMetadata: String? = null,

    /**
     * 是否为该类型的主凭证（如主要密码）
     */
    var isPrimary: Boolean? = false,

    /**
     * 凭证过期时间（用于临时凭证）
     */
    var expiresAt: OffsetDateTime? = null,

    /**
     * 最后使用时间
     */
    var lastUsedAt: OffsetDateTime? = null,

    /**
     * 状态：1=正常, 0=已禁用, 2=已过期, 3=已撤销
     */
    var status: Int? = 1,

    /**
     * 删除时间
     */
    var deletedAt: OffsetDateTime? = null,

    /**
     * 创建时间
     */
    var createdAt: OffsetDateTime? = null,

    /**
     * 创建者成员ID（记录谁创建了这个凭证）
     */
    var createdBy: Long? = null,

    /**
     * 更新时间
     */
    var updatedAt: OffsetDateTime? = null
) {
    companion object {
        /** 作用域类型常量 */
        const val SCOPE_GLOBAL = "GLOBAL"
        const val SCOPE_TENANT = "TENANT"
        const val SCOPE_EXTERNAL = "EXTERNAL"

        /** 凭证类型常量 */
        const val TYPE_PASSWORD = "PASSWORD"
        const val TYPE_TOTP = "TOTP"
        const val TYPE_SMS = "SMS"
        const val TYPE_EMAIL = "EMAIL"
        const val TYPE_WEBAUTHN = "WEBAUTHN"
        const val TYPE_SOCIAL = "SOCIAL"
        const val TYPE_LDAP = "LDAP"
        const val TYPE_SAML = "SAML"
        const val TYPE_PERSONAL_API_KEY = "PERSONAL_API_KEY"

        /** 状态常量 */
        const val STATUS_ACTIVE = 1
        const val STATUS_DISABLED = 0
        const val STATUS_EXPIRED = 2
        const val STATUS_REVOKED = 3
    }

    /**
     * 是否为正常状态
     */
    fun isActive(): Boolean = status == STATUS_ACTIVE && deletedAt == null

    /**
     * 是否已删除
     */
    fun isDeleted(): Boolean = deletedAt != null

    /**
     * 是否已禁用
     */
    fun isDisabled(): Boolean = status == STATUS_DISABLED

    /**
     * 是否已过期（仅检查过期时间，状态检查由 isActive() 负责）
     */
    fun isExpired(): Boolean = expiresAt != null && OffsetDateTime.now().isAfter(expiresAt)

    /**
     * 是否为全局凭证
     */
    fun isGlobal(): Boolean = SCOPE_GLOBAL == scopeType

    /**
     * 是否为租户级凭证
     */
    fun isTenantScoped(): Boolean = SCOPE_TENANT == scopeType

    /**
     * 是否为外部IdP凭证
     */
    fun isExternal(): Boolean = SCOPE_EXTERNAL == scopeType

    /**
     * 是否为密码凭证
     */
    fun isPassword(): Boolean = TYPE_PASSWORD == credentialType

    /**
     * 是否为TOTP凭证
     */
    fun isTotp(): Boolean = TYPE_TOTP == credentialType

    /**
     * 是否为WebAuthn凭证
     */
    fun isWebAuthn(): Boolean = TYPE_WEBAUTHN == credentialType

    /**
     * 是否为社交登录凭证
     */
    fun isSocial(): Boolean = TYPE_SOCIAL == credentialType

    /**
     * 是否为个人API密钥凭证
     */
    fun isPersonalApiKey(): Boolean = TYPE_PERSONAL_API_KEY == credentialType

    /**
     * 标记为已使用
     */
    fun markAsUsed() {
        lastUsedAt = OffsetDateTime.now()
    }
}
