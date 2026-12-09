package net.uiam.authn.service

import java.time.Duration

/**
 * Token 黑名单服务接口
 *
 * 管理已撤销的 Token（JTI），用于：
 * - 登出后使 Token 失效
 * - 刷新 Token 后使旧 Token 失效
 * - 管理员强制用户登出
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
interface ITokenBlacklistService {

    /**
     * 将 Token 加入黑名单
     *
     * @param jti Token 的 JWT ID
     * @param reason 加入黑名单的原因
     * @param ttl Token 剩余有效期（用于设置黑名单条目的过期时间）
     */
    fun addToBlacklist(jti: String, reason: String, ttl: Duration?)

    /**
     * 检查 Token 是否在黑名单中
     *
     * @param jti Token 的 JWT ID
     * @return 是否在黑名单中
     */
    fun isBlacklisted(jti: String): Boolean

    /**
     * 从黑名单中移除 Token
     *
     * @param jti Token 的 JWT ID
     */
    fun removeFromBlacklist(jti: String)

    /**
     * 登出时将 Token 加入黑名单
     *
     * @param jti Token 的 JWT ID
     * @param ttl Token 剩余有效期
     */
    fun blacklistOnLogout(jti: String, ttl: Duration?)

    /**
     * 因刷新将旧 access Token 加入黑名单（integration-scenarios 005）：
     * 消除刷新后的并发双活窗口（旧 access 在剩余 TTL 内仍可用）。
     */
    fun blacklistOnRefresh(jti: String, ttl: Duration? = null)

    /**
     * 批量将 Token 加入黑名单
     *
     * @param jtis Token JWT ID 集合
     * @param reason 加入黑名单的原因
     * @param ttl Token 剩余有效期
     */
    fun addAllToBlacklist(jtis: Collection<String>, reason: String, ttl: Duration?)
}
