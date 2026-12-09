package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * WebAuthn 凭证响应
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class WebAuthnCredentialResp(

    /** 凭证ID */
    @field:JsonProperty("credentialId")
    val credentialId: String,

    /** 凭证类型 */
    val type: String,

    /** 显示名称（设备名称） */
    @field:JsonProperty("displayName")
    val displayName: String,

    /** 传输方式 */
    val transports: List<String>,

    /** 证明类型 */
    @field:JsonProperty("attestationType")
    val attestationType: String,

    /** AAGUID */
    val aaguid: String? = null,

    /** 是否可发现（Passkey） */
    @field:JsonProperty("isDiscoverable")
    val isDiscoverable: Boolean,

    /** 是否为备份凭证 */
    @field:JsonProperty("isBackup")
    val isBackup: Boolean,

    /** 是否可用作备份 */
    @field:JsonProperty("isBackupEligible")
    val isBackupEligible: Boolean,

    /** 最后使用时间 */
    @field:JsonProperty("lastUsedAt")
    val lastUsedAt: OffsetDateTime? = null,

    /** 创建时间 */
    @field:JsonProperty("createdAt")
    val createdAt: OffsetDateTime,

    /** 图标URL */
    @field:JsonProperty("iconUrl")
    val iconUrl: String? = null
)
