package net.uiam.authn.service.impl

import net.uiam.authn.domain.resp.SessionData
import net.uiam.authn.domain.resp.SessionInfo
import net.uiam.authn.service.ISessionManagementService
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import java.time.Duration

/**
 * 会话管理服务
 *
 * 管理用户的多设备登录会话，支持：
 * - 最大会话数限制
 * - 会话列表查询
 * - 会话踢出
 *
 * Redis 数据结构：
 * - Key: session:user:{userId}
 * - Type: Hash (sessionId -> SessionInfo JSON)
 * - TTL: 与 token 过期时间一致
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Service
class SessionManagementServiceImpl(
    private val redisTemplate: RedisTemplate<String, String>,
    private val activeTokenService: net.uiam.protocol.oidc.service.IActiveTokenService
) : ISessionManagementService {
    companion object {
        private const val SESSION_KEY_PREFIX = "session:user:"
        private const val DEFAULT_MAX_SESSIONS = 10
        private val objectMapper = JsonMapper.builder().findAndAddModules().build()
    }

    /**
     * 创建新会话
     *
     * 如果会话数超过最大值，移除最旧的会话
     *
     * @param userId 用户 ID
     * @param sessionId 会话 ID（token JTI）
     * @param sessionInfo 会话信息
     * @param ttl 过期时间（秒）
     * @return 是否创建成功（false 表示会话已满且无法创建）
     */
    override fun createSession(
        userId: Long,
        sessionId: String,
        sessionInfo: SessionInfo,
        ttl: Long,
        maxSessions: Int
    ): Boolean {
        val key = sessionKey(userId)

        // 获取当前会话数
        val currentCount = getSessionCount(userId)

        // 如果超过最大会话数，移除最旧的会话
        if (currentCount >= maxSessions) {
            // 移除最旧的会话
            val oldestSessionId = getOldestSession(userId)
            if (oldestSessionId != null) {
                removeSession(userId, oldestSessionId)
            } else {
                return false
            }
        }

        // 添加新会话
        val sessionInfoJson = objectMapper.writeValueAsString(sessionInfo)
        redisTemplate.opsForHash<String, String>().put(key, sessionId, sessionInfoJson)

        // 设置过期时间
        redisTemplate.expire(key, Duration.ofSeconds(ttl))

        return true
    }

    /**
     * 移除会话
     *
     * @param userId 用户 ID
     * @param sessionId 会话 ID
     */
    override fun removeSession(userId: Long, sessionId: String) {
        val key = sessionKey(userId)
        redisTemplate.opsForHash<String, String>().delete(key, sessionId)

        // 同时从 ActiveTokenService 中移除
        activeTokenService.removeToken(userId, sessionId)
    }

    /**
     * 移除用户的所有会话（强制登出）
     *
     * @param userId 用户 ID
     * @return 移除的会话数量
     */
    override fun removeAllSessions(userId: Long): Long {
        val key = sessionKey(userId)
        val size = redisTemplate.opsForHash<String, String>().size(key) ?: 0L
        redisTemplate.delete(key)

        // 同时从 ActiveTokenService 中移除
        activeTokenService.clearAllTokens(userId)

        return size
    }

    /**
     * 获取用户的所有会话
     *
     * @param userId 用户 ID
     * @return 会话列表
     */
    override fun getSessions(userId: Long): List<SessionData> {
        val key = sessionKey(userId)
        val sessions = redisTemplate.opsForHash<String, String>().entries(key) ?: return emptyList()

        return sessions.map { (sessionId, sessionInfoJson) ->
            val sessionInfo = objectMapper.readValue(sessionInfoJson, SessionInfo::class.java)
            SessionData(sessionId, sessionInfo)
        }
    }

    /**
     * 获取会话数量
     *
     * @param userId 用户 ID
     * @return 会话数量
     */
    override fun getSessionCount(userId: Long): Long {
        val key = sessionKey(userId)
        return redisTemplate.opsForHash<String, String>().size(key) ?: 0L
    }

    /**
     * 检查会话是否存在
     *
     * @param userId 用户 ID
     * @param sessionId 会话 ID
     * @return 是否存在
     */
    override fun hasSession(userId: Long, sessionId: String): Boolean {
        val key = sessionKey(userId)
        return redisTemplate.opsForHash<String, String>().hasKey(key, sessionId) == true
    }

    /**
     * 更新会话信息
     *
     * @param userId 用户 ID
     * @param sessionId 会话 ID
     * @param sessionInfo 新的会话信息
     */
    override fun updateSession(userId: Long, sessionId: String, sessionInfo: SessionInfo) {
        val key = sessionKey(userId)
        val sessionInfoJson = objectMapper.writeValueAsString(sessionInfo)
        redisTemplate.opsForHash<String, String>().put(key, sessionId, sessionInfoJson)
    }

    /**
     * 刷新会话过期时间
     *
     * @param userId 用户 ID
     * @param ttl 过期时间（秒）
     */
    override fun refreshSessionExpiration(userId: Long, ttl: Long) {
        val key = sessionKey(userId)
        redisTemplate.expire(key, Duration.ofSeconds(ttl))
    }

    /**
     * 获取最旧的会话 ID
     */
    private fun getOldestSession(userId: Long): String? {
        val sessions = getSessions(userId)
        return sessions.minByOrNull { it.sessionInfo.createdAt ?: 0L }?.sessionId
    }

    /**
     * 构建会话 Key
     */
    private fun sessionKey(userId: Long): String {
        return "$SESSION_KEY_PREFIX$userId"
    }
}
