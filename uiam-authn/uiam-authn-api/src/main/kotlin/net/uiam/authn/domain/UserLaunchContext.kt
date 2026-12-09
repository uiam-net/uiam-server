package net.uiam.authn.domain

/**
 * 发起 SSO 启动的当前用户上下文（用户端 launch 链路专用）。
 *
 * 由 Controller 从既有认证上下文（membershipId + membership 档案）组装，
 * 服务端据此构造协议启动参数（如 OIDC login_hint、P2 SAML POST 表单字段），
 * 不发明新的身份体系。
 *
 * @param userId 当前用户内部标识（membership id 字符串，仅服务端流转，不进 wire）
 * @param username 用户名（membership.username）
 * @param email 邮箱（可空；HEADER 反代签名 userinfo 等场景消费）
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
data class UserLaunchContext(
    val userId: String,
    val username: String,
    val email: String? = null,
)
