package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * WebAuthn 用户信息
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class WebAuthnUserResp(

    /** 用户ID */
    val id: String,

    /** 用户名 */
    val name: String,

    /** 显示名称 */
    @field:JsonProperty("displayName")
    val displayName: String,

    /** 图标URL */
    val icon: String? = null
)
