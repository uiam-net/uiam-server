package net.uiam.authn.domain.resp

/**
 * 用户注册响应
 *
 * @author UIAM Team
 * @since 2025-02-07
 */
data class RegisterResp(
    val userId: String,
    val username: String,
    val message: String = "注册成功"
)
