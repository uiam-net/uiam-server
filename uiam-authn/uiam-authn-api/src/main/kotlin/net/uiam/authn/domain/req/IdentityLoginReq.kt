package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 身份登录请求（使用新身份模型）
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
data class IdentityLoginReq(
    /**
     * 租户代码（可选，不提供则尝试全局查询）
     */
    @JsonProperty("tenant_code")
    var tenantCode: String? = null,

    /**
     * 登录标识符（用户名/邮箱/手机号）
     */
    @field:NotBlank(message = "登录标识符不能为空")
    @JsonProperty("identifier")
    var identifier: String? = null,

    /**
     * 密码
     */
    @field:NotBlank(message = "密码不能为空")
    @field:Size(min = 6, max = 50, message = "密码长度必须在6-50位之间")
    @JsonProperty("password")
    var password: String? = null,

    /**
     * 验证码Key（可选）
     */
    @JsonProperty("captcha_key")
    var captchaKey: String? = null,

    /**
     * 验证码（可选）
     */
    @JsonProperty("captcha")
    var captcha: String? = null
)
