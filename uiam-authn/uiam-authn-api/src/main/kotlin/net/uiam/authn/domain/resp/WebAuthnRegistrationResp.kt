package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * WebAuthn 注册响应
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class WebAuthnRegistrationResp(

    /** 挑战值 */
    val challenge: String,

    /** RP ID */
    @field:JsonProperty("rpId")
    val rpId: String,

    /** RP 名称 */
    @field:JsonProperty("rpName")
    val rpName: String,

    /** 用户信息 */
    val user: WebAuthnUserResp,

    /** 超时时间（毫秒） */
    val timeout: Long,

    /** 是否需要用户验证 */
    @field:JsonProperty("userVerification")
    val userVerification: String? = null,

    /** 证明类型 */
    val attestation: String? = null,

    /** 排除的凭证ID列表（Base64URL编码） */
    @field:JsonProperty("excludeCredentials")
    val excludeCredentials: List<WebAuthnCredentialDescriptorResp>? = null,

    /** 认证器选择标准 */
    val authenticatorSelection: WebAuthnAuthenticatorResp? = null,

    /** 扩展 */
    val extensions: Map<String, Any>? = null
)
