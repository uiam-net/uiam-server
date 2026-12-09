package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank

/**
 * WebAuthn 注册请求
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class WebAuthnRegistrationReq(
    // 租户/用户由会话派生（controller 解析后传给 service），不作为请求字段

    /** 显示名称 */
    @field:NotBlank(message = "显示名称不能为空")
    @field:JsonProperty("displayName")
    val displayName: String,

    /** 客户端数据JSON（Base64URL编码） */
    @field:NotBlank(message = "客户端数据不能为空")
    @field:JsonProperty("clientDataJSON")
    val clientDataJSON: String,

    /** Attestation Object（Base64URL编码） */
    @field:NotBlank(message = "证明对象不能为空")
    @field:JsonProperty("attestationObject")
    val attestationObject: String,

    /** 传输方式 */
    val transports: List<String>? = null
)
