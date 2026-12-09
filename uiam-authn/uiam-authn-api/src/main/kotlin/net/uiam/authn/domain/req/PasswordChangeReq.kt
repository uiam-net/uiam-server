package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 修改密码请求
 *
 * 用户修改自己的密码，需要验证原密码
 *
 * @author UIAM Team
 */
data class PasswordChangeReq(
    /** 原密码 */
    @field:NotBlank(message = "原密码不能为空")
    @field:JsonProperty("old_password")
    val oldPassword: String,

    /** 新密码 */
    @field:NotBlank(message = "新密码不能为空")
    @field:Size(min = 6, max = 100, message = "密码长度必须在6-100字符之间")
    @field:JsonProperty("new_password")
    val newPassword: String
)
