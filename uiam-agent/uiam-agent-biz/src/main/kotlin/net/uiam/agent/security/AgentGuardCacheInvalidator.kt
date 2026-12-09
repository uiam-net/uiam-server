package net.uiam.agent.security

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.connection.Message
import org.springframework.data.redis.connection.MessageListener
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.stereotype.Component
import java.util.concurrent.ConcurrentHashMap

/**
 * 集群级 Agent 准入守卫缓存失效器（ADR-6 秒级 Kill Switch）。
 *
 * - 当 Agent 状态变更（suspend / retire / activate / transferOwner / updateAutonomy /
 *   orphaned / AIC 同步）时，主动删除 Redis 键 `uiam:agent:guard:{clientId}` 并向
 *   [INVALIDATE_CHANNEL] 广播 `clientId`；
 * - 各节点通过本地监听器清除 L1 进程内短缓存；无 Redis 时自动降级清理本地缓存。
 */
@Component
open class AgentGuardCacheInvalidator(
    private val redisTemplateProvider: ObjectProvider<StringRedisTemplate>? = null
) : MessageListener {

    private val logger = LoggerFactory.getLogger(AgentGuardCacheInvalidator::class.java)

    /** 进程内 L1 缓存引用（由 McpAccessGuard 注册清理回调，避免双向循环依赖）。 */
    private val localEvictHooks = ConcurrentHashMap.newKeySet<(String) -> Unit>()

    open fun registerLocalEvictHook(hook: (String) -> Unit) {
        localEvictHooks.add(hook)
    }

    open fun evict(clientId: String?) {
        if (clientId.isNullOrBlank()) return
        evictLocal(clientId)
        val redis = runCatching { redisTemplateProvider?.ifAvailable }.getOrNull() ?: return
        runCatching {
            redis.delete(redisKey(clientId))
            redis.convertAndSend(INVALIDATE_CHANNEL, clientId)
        }.onFailure {
            logger.warn("Redis 失效 Agent 守卫缓存失败 clientId={} err={}", clientId, it.message)
        }
    }

    override fun onMessage(message: Message, pattern: ByteArray?) {
        val clientId = runCatching { String(message.body, Charsets.UTF_8) }.getOrNull()?.trim()
        if (!clientId.isNullOrBlank()) {
            evictLocal(clientId)
        }
    }

    private fun evictLocal(clientId: String) {
        localEvictHooks.forEach { hook ->
            runCatching { hook(clientId) }
        }
    }

    companion object {
        const val REDIS_KEY_PREFIX = "uiam:agent:guard:"
        const val INVALIDATE_CHANNEL = "uiam:agent:guard:invalidate"

        fun redisKey(clientId: String): String = "$REDIS_KEY_PREFIX$clientId"
    }
}
