package net.uiam.authn.service.impl

import net.uiam.core.context.RequestContext
import net.uiam.protocol.oidc.service.IActiveTokenService
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import java.time.Duration

/**
 * 活跃 Token 管理服务
 *
 * 基于 Redis 存储用户的活跃 token 列表，实现单设备登录功能
 *
 * Redis 数据结构：
 * - Key: user:active_tokens:{tenant_code}:{user_id}
 * - Type: Set
 * - Value: token 的 jti (JWT ID)
 * - TTL: 与 token 过期时间一致
 *
 * @author UIAM Team
 */
@Service
open class ActiveTokenServiceImpl(
    private val redisTemplate: RedisTemplate<String, String>
) : IActiveTokenService {

    companion object {
        private const val ACTIVE_TOKENS_KEY_PREFIX = "user:active_tokens:"
        private const val JTI_TO_USER_KEY_PREFIX = "token:jti_to_user:"
    }

    /**
     * 实现协议层接口：保存活跃 Token
     */
    override fun saveActiveToken(userId: Long, tenantCode: String, jti: String, expiresIn: Long) {
        val key = buildKey(tenantCode, userId.toString())

        // 清除该用户的所有旧 token（实现单设备登录）
        redisTemplate.delete(key)

        // 添加新 token
        redisTemplate.opsForSet().add(key, jti)

        // 设置过期时间（与 token 过期时间一致）
        redisTemplate.expire(key, Duration.ofSeconds(expiresIn))

        // 保存 jti 到用户映射（用于快速查询）
        val jtiKey = buildJtiKey(jti)
        redisTemplate.opsForValue().set(jtiKey, "$tenantCode:$userId", Duration.ofSeconds(expiresIn))
    }

    /**
     * 实现协议层接口：检查是否是活跃 Token
     */
    override fun isActiveToken(jti: String): Boolean {
        val jtiKey = buildJtiKey(jti)
        val userInfo = redisTemplate.opsForValue().get(jtiKey) ?: return false

        val parts = userInfo.split(":")
        if (parts.size != 2) return false

        val tenantCode = parts[0]
        val userId = parts[1]
        val key = buildKey(tenantCode, userId)

        val isActive = redisTemplate.opsForSet().isMember(key, jti)
        return isActive == true
    }

    /**
     * 检查用户是否有指定的活跃 Token
     */
    override fun isTokenActive(userId: Long, tokenJti: String): Boolean {
        return isActiveToken(tokenJti)
    }

    /**
     * 实现协议层接口：移除活跃 Token
     */
    override fun removeActiveToken(userId: Long, tenantCode: String) {
        val key = buildKey(tenantCode, userId.toString())
        redisTemplate.delete(key)
    }

    /**
     * 移除指定的 Token
     */
    override fun removeToken(userId: Long, tokenJti: String) {
        val key = buildKey(currentTenantCode(), userId.toString())
        redisTemplate.opsForSet().remove(key, tokenJti)

        // 同时删除 jti 映射
        val jtiKey = buildJtiKey(tokenJti)
        redisTemplate.delete(jtiKey)
    }

    /**
     * 清除用户的所有活跃 Token
     */
    override fun clearAllTokens(userId: Long) {
        val key = buildKey(currentTenantCode(), userId.toString())
        redisTemplate.delete(key)
    }

    /**
     * 实现协议层接口：获取活跃 Token JTI
     */
    override fun getActiveTokenJti(userId: Long, tenantCode: String): String? {
        val key = buildKey(tenantCode, userId.toString())
        val jtis = redisTemplate.opsForSet().members(key) ?: emptySet()
        return jtis.firstOrNull()
    }

    /**
     * 获取用户的所有活跃 Token
     */
    override fun getActiveTokens(userId: Long): Set<String> {
        val key = buildKey(currentTenantCode(), userId.toString())
        return redisTemplate.opsForSet().members(key) ?: emptySet()
    }

    /**
     * 获取用户活跃 Token 数量
     */
    override fun getActiveTokenCount(userId: Long): Long {
        val key = buildKey(currentTenantCode(), userId.toString())
        return redisTemplate.opsForSet().size(key) ?: 0L
    }

    // ========== 以下是业务层的扩展方法 ==========

    /**
     * 获取用户在某租户下的所有活跃 Token jti（显式租户维度）。
     *
     * 供主体级撤销（018）在无请求上下文（identity 级禁用等系统操作）时读取：
     * 活跃 token 桶按租户 code 分桶，此处必须用 token 归属租户的 code 而非当前上下文。
     */
    open fun getActiveTokensByTenant(userId: Long, tenantCode: String): Set<String> {
        val key = buildKey(tenantCode, userId.toString())
        return redisTemplate.opsForSet().members(key) ?: emptySet()
    }

    /**
     * 添加新的活跃 token，并清除该用户的所有旧 token
     *
     * @param userId 用户 ID
     * @param tokenJti Token 的 JWT ID
     * @param ttl Token 过期时间（秒）
     */
    open fun addActiveToken(userId: Long, tokenJti: String, ttl: Long) {
        saveActiveToken(userId, currentTenantCode(), tokenJti, ttl)
    }

    /**
     * 更新 token 的过期时间
     *
     * @param userId 用户 ID
     * @param ttl 新的过期时间（秒）
     */
    open fun updateTokenExpiration(userId: Long, ttl: Long) {
        val key = buildKey(currentTenantCode(), userId.toString())
        redisTemplate.expire(key, Duration.ofSeconds(ttl))
    }

    /**
     * 当前租户代码（062 修复：此前无 tenantCode 参数的方法硬编码 "default"，
     * 与 saveActiveToken 按真实租户分桶的 key 对不上——logout/all 等操作清错桶）。
     * 无租户上下文（系统任务等）时回退 "default" 保持向后兼容。
     */
    private fun currentTenantCode(): String {
        return RequestContext.getTenantCode().takeIf { it.isNotBlank() } ?: "default"
    }

    /**
     * 构建 Redis Key
     */
    private fun buildKey(tenantCode: String, userId: String): String {
        return "$ACTIVE_TOKENS_KEY_PREFIX$tenantCode:$userId"
    }

    /**
     * 构建 JTI 映射 Key
     */
    private fun buildJtiKey(jti: String): String {
        return "$JTI_TO_USER_KEY_PREFIX$jti"
    }
}
