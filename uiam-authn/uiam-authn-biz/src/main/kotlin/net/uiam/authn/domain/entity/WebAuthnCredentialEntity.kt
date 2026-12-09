package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * WebAuthn/Passkey 凭证实体
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class WebAuthnCredentialEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 用户ID */
    var userId: Long? = null,

    /** 凭证ID（Base64URL编码，取自 attestation authenticatorData） */
    var credentialId: String? = null,

    /**
     * 凭证公钥材料（Base64URL 的 attestedCredentialData 序列化：aaguid+credentialId+COSE key），
     * registration 时经 webauthn4j 验证后落库，assertion 验签时还原使用
     */
    var publicKey: String? = null,

    /** 凭证类型：public-key, Discoverable */
    var type: String? = null,

    /** 传输方式：internal, hybrid, public_key */
    var transports: String? = null,

    /** 证明类型：none, indirect, direct, enterprise */
    var attestationType: String? = null,

    /** AAGUID（认证器授权GUID） */
    var aaguid: String? = null,

    /** 签名计数器 */
    var signCount: Long = 0,

    /** 用户标识（用于识别用户） */
    var userHandle: String? = null,

    /** 显示名称（设备名称） */
    var displayName: String? = null,

    /** 图标URL */
    var iconUrl: String? = null,

    /** 是否可发现 */
    var isDiscoverable: Boolean = false,

    /** 是否可用作备份 */
    var isBackupEligible: Boolean = false,

    /** 是否为备份凭证 */
    var isBackup: Boolean = false,

    /** 最后使用时间 */
    var lastUsedAt: OffsetDateTime? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null
) {
    companion object {
        /** 凭证类型：公钥 */
        const val TYPE_PUBLIC_KEY = "public-key"

        /** 证明类型：无 */
        const val ATTESTATION_NONE = "none"

        /** 证明类型：间接 */
        const val ATTESTATION_INDIRECT = "indirect"

        /** 证明类型：直接 */
        const val ATTESTATION_DIRECT = "direct"

        /** 证明类型：企业 */
        const val ATTESTATION_ENTERPRISE = "enterprise"

        /** 传输方式：内部 */
        const val TRANSPORT_INTERNAL = "internal"

        /** 传输方式：混合 */
        const val TRANSPORT_HYBRID = "hybrid"

        /** 传输方式：公钥 */
        const val TRANSPORT_PUBLIC_KEY = "public_key"
    }
}
