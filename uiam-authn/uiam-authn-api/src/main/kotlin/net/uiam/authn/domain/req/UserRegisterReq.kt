package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import jakarta.validation.constraints.Email
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 用户注册请求
 *
 * @author UIAM Team
 * @since 2025-02-07
 */
data class UserRegisterReq(
    /**
     * 租户代码
     */
    @field:NotBlank(message = "租户代码不能为空")
    val tenantCode: String,

    /**
     * 用户名
     */
    @field:NotBlank(message = "用户名不能为空")
    @field:Size(min = 3, max = 50, message = "用户名长度必须在3-50个字符之间")
    val username: String,

    /**
     * 密码
     */
    @field:NotBlank(message = "密码不能为空")
    @field:Size(min = 6, max = 128, message = "密码长度必须在6-128个字符之间")
    val password: String,

    /**
     * 确认密码
     */
    @field:NotBlank(message = "确认密码不能为空")
    val confirmPassword: String,

    /**
     * 邮箱（可选）
     */
    @field:Email(message = "邮箱格式不正确")
    val email: String? = null,

    /**
     * 手机号（可选）
     */
    @field:Size(min = 11, max = 11, message = "手机号格式不正确")
    val phone: String? = null,

    /**
     * 昵称（可选）
     */
    val nickname: String? = null,

    /**
     * 头像URL（可选）
     */
    val avatar: String? = null,

    /**
     * 验证码
     */
    @field:NotBlank(message = "验证码不能为空")
    val captcha: String? = null,

    /**
     * 验证码Key
     */
    @field:NotBlank(message = "验证码Key不能为空")
    val captchaKey: String? = null,

    /**
     * 扩展属性值（可选，fieldUuid → 值；写入失败不阻断注册）
     */
    @field:JsonProperty("custom_fields")
    val customFields: Map<String, Any?>? = null,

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
