package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 密码重置确认请求
 *
 * @author UIAM Team
 * @since 2025-02-07
 */
data class PasswordResetConfirmReq(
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
    @field:NotBlank(message = "验证码不能为空")
    val verificationCode: String,

    /**
     * 新密码
     */
    @field:NotBlank(message = "新密码不能为空")
    @field:Size(min = 6, max = 128, message = "密码长度必须在6-128个字符之间")
    val newPassword: String,

    /**
     * 确认密码
     */
    @field:NotBlank(message = "确认密码不能为空")
    val confirmPassword: String,

    /**
     * 空间代码（可选；缺省按 "default" → "portal" → 租户首个活跃空间回退）
     */
    @field:JsonProperty("space_code")
    val spaceCode: String? = null
) : Serializable {

    companion object {
        private const val serialVersionUID = 1L
    }
}
