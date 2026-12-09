package net.uiam.authn.domain.model

/**
 * 黑名单信息
 *
 * 表示 Token 黑名单条目的详细信息
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
data class BlacklistInfo(
    /**
     * Token 的 JWT ID
     */
    val jti: String,

    /**
     * 加入黑名单的原因
     * - logout: 用户登出
     * - refresh: Token 刷新
     * - admin_revoke: 管理员撤销
     * - password_change: 密码修改
     */
    val reason: String,

    /**
     * 加入黑名单的时间戳（毫秒）
     */
    val timestamp: Long
)
