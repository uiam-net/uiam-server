package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * WebAuthn 认证器选择标准
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class WebAuthnAuthenticatorResp(

    /** 认证器附件模式 */
    @field:JsonProperty("authenticatorAttachment")
    val authenticatorAttachment: String? = null,

    /** 是否需要用户验证 */
    @field:JsonProperty("requireUserVerification")
    val requireUserVerification: Boolean? = null,

    /** 居民密钥要求 */
    @field:JsonProperty("residentKey")
    val residentKey: String? = null
)
