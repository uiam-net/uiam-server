package net.uiam.protocol.oidc.service

/**
 * 活跃 Token 管理服务接口
 *
 * 协议层定义接口，业务层提供实现
 * 用于支持单设备登录等业务场景
 *
 * @author UIAM Team
 */
interface IActiveTokenService {

    /**
     * 保存活跃 Token
     *
     * @param userId 用户 ID
     * @param tenantCode 租户编码
     * @param jti Token 唯一标识 (JWT ID)
     * @param expiresIn 过期时间（秒）
     */
    fun saveActiveToken(userId: Long, tenantCode: String, jti: String, expiresIn: Long)

    /**
     * 检查是否是活跃 Token
     *
     * @param jti Token 唯一标识
     * @return true 表示是活跃 Token，false 表示不是或已失效
     */
    fun isActiveToken(jti: String): Boolean

    /**
     * 检查用户是否有指定的活跃 Token
     *
     * @param userId 用户 ID
     * @param tokenJti Token 的 JWT ID
     * @return 是否存在
     */
    fun isTokenActive(userId: Long, tokenJti: String): Boolean

    /**
     * 移除活跃 Token
     *
     * @param userId 用户 ID
     * @param tenantCode 租户编码
     */
    fun removeActiveToken(userId: Long, tenantCode: String)

    /**
     * 移除指定的 Token
     *
     * @param userId 用户 ID
     * @param tokenJti Token 的 JWT ID
     */
    fun removeToken(userId: Long, tokenJti: String)

    /**
     * 清除用户所有活跃 Token
     *
     * @param userId 用户 ID
     */
    fun clearAllTokens(userId: Long)

    /**
     * 获取用户当前活跃的 Token JTI
     *
     * @param userId 用户 ID
     * @param tenantCode 租户编码
     * @return Token JTI，如果不存在返回 null
     */
    fun getActiveTokenJti(userId: Long, tenantCode: String): String?

    /**
     * 获取用户所有活跃 Token
     *
     * @param userId 用户 ID
     * @return Token JTI 集合
     */
    fun getActiveTokens(userId: Long): Set<String>

    /**
     * 获取用户活跃 Token 数量
     *
     * @param userId 用户 ID
     * @return Token 数量
     */
    fun getActiveTokenCount(userId: Long): Long
}
