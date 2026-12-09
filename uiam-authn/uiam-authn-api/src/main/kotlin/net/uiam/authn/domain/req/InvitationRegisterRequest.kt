package net.uiam.authn.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 邀请码注册请求
 *
 * 用户通过邀请链接注册时使用的请求体
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
data class InvitationRegisterRequest(
    @field:NotBlank(message = "用户名不能为空")
    @field:Size(min = 3, max = 50)
    val username: String,

    @field:NotBlank(message = "密码不能为空")
    @field:Size(min = 6, max = 128)
    val password: String,

    @field:NotBlank
    val confirmPassword: String,

    val email: String? = null,
    val phone: String? = null,
    val nickname: String? = null
)
