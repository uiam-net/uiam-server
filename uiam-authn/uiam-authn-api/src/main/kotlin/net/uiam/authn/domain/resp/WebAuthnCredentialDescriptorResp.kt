package net.uiam.authn.domain.resp

/**
 * WebAuthn 凭证描述符
 *
 * 用于在注册和登录流程中描述凭证
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class WebAuthnCredentialDescriptorResp(

    /** 凭证ID（Base64URL编码） */
    val id: String,

    /** 凭证类型 */
    val type: String = "public-key",

    /** 传输方式 */
    val transports: List<String>? = null
)
