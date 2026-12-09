package net.uiam.authn.domain.req

import java.io.Serializable
import jakarta.validation.constraints.NotBlank

/**
 * 密码重置请求
 *
 * @author UIAM Team
 * @since 2025-02-07
 */
data class PasswordResetReq(
    /**
     * 租户代码
     */
    @field:NotBlank(message = "租户代码不能为空")
    val tenantCode: String,

    /**
     * 账号（邮箱或手机号）
     */
    @field:NotBlank(message = "账号不能为空")
    val account: String,

    /**
     * 验证码
     */
    val captcha: String? = null,

    /**
     * 验证码 Key
     */
    val captchaKey: String? = null
) : Serializable {

    companion object {
        private const val serialVersionUID = 1L
    }
}
