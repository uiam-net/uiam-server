package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank

/**
 * WebAuthn 登录请求
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class WebAuthnLoginReq(
    // 租户由会话派生，不作为请求字段

    /** 用户标识（用户名或邮箱） */
    @field:NotBlank(message = "用户标识不能为空")
    @field:JsonProperty("userIdentifier")
    val userIdentifier: String,

    /** 凭证ID（Base64URL编码） */
    @field:NotBlank(message = "凭证ID不能为空")
    @field:JsonProperty("credentialId")
    val credentialId: String,

    /** 客户端数据JSON（Base64URL编码） */
    @field:NotBlank(message = "客户端数据不能为空")
    @field:JsonProperty("clientDataJSON")
    val clientDataJSON: String,

    /** 认证器数据（Base64URL编码） */
    @field:NotBlank(message = "认证器数据不能为空")
    @field:JsonProperty("authenticatorData")
    val authenticatorData: String,

    /** 签名（Base64URL编码） */
    @field:NotBlank(message = "签名不能为空")
    val signature: String,

    /** 用户控制字节（可选） */
    @field:JsonProperty("userHandle")
    val userHandle: String? = null,

    /** 空间 UUID（可选；无状态登录页显式指定） */
    @field:JsonProperty("space_id")
    val spaceId: String? = null,

    /**
     * 认证 flow 会话令牌（task-14，spec §6.3；可选）。
     * 传入时：assertion 验证成功后把主因子证据回填进该 flow 会话（按策略补 MFA），
     * 响应 flow 字段挂 continuation；不传则现语义零变化。
     */
    @field:JsonProperty("flow_token")
    val flowToken: String? = null
)
