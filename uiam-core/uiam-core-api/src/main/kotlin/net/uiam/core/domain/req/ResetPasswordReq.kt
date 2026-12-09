package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 管理员重置密码请求
 *
 * @author UIAM Team
 */
data class ResetPasswordReq(
    @field:NotBlank(message = "新密码不能为空")
    @field:Size(min = 6, max = 100, message = "密码长度必须在6-100字符之间")
    @field:JsonProperty("new_password")
    val newPassword: String
)
