package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * RFC 7591 初始访问令牌（管理端列表/详情视图）
 *
 * 不含令牌哈希/明文——明文仅 [RegistrationTokenSecretResp] 签发当次返回。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
data class RegistrationTokenResp(
    /** 令牌 UUID（外部标识） */
    @field:JsonProperty("id")
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    @field:JsonProperty("name")
    val name: String? = null,

    /** ACTIVE / REVOKED */
    @field:JsonProperty("status")
    val status: String = "ACTIVE",

    @field:JsonProperty("max_uses")
    val maxUses: Int = 10,

    @field:JsonProperty("use_count")
    val useCount: Int = 0,

    /** 允许申请的 scope 白名单（空=平台默认集） */
    @field:JsonProperty("allowed_scopes")
    val allowedScopes: List<String> = emptyList(),

    @field:JsonProperty("expires_at")
    val expiresAt: OffsetDateTime = OffsetDateTime.now(),

    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime = OffsetDateTime.now()
)

/**
 * 令牌签发一次性响应：明文 `rt-` 令牌仅本次返回，服务端只存 SHA-256 哈希。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
data class RegistrationTokenSecretResp(
    @field:JsonProperty("id")
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    @field:JsonProperty("name")
    val name: String? = null,

    /** 明文注册令牌（rt- 前缀）——仅此一次返回 */
    @field:JsonProperty("token")
    val token: String,

    @field:JsonProperty("max_uses")
    val maxUses: Int = 10,

    @field:JsonProperty("allowed_scopes")
    val allowedScopes: List<String> = emptyList(),

    @field:JsonProperty("expires_at")
    val expiresAt: OffsetDateTime = OffsetDateTime.now(),

    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime = OffsetDateTime.now()
)
