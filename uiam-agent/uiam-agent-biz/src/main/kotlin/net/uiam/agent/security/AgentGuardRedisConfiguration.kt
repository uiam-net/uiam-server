package net.uiam.agent.security

import org.springframework.boot.autoconfigure.condition.ConditionalOnBean
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.data.redis.connection.RedisConnectionFactory
import org.springframework.data.redis.listener.ChannelTopic
import org.springframework.data.redis.listener.RedisMessageListenerContainer

/**
 * 集群级 Agent 守卫缓存 Pub/Sub 失效订阅配置（有 Redis 连接工厂时自动激活）。
 */
@Configuration
@ConditionalOnBean(RedisConnectionFactory::class)
open class AgentGuardRedisConfiguration {

    @Bean
    open fun agentGuardInvalidationListenerContainer(
        connectionFactory: RedisConnectionFactory,
        invalidator: AgentGuardCacheInvalidator
    ): RedisMessageListenerContainer {
        return RedisMessageListenerContainer().apply {
            setConnectionFactory(connectionFactory)
            addMessageListener(invalidator, ChannelTopic(AgentGuardCacheInvalidator.INVALIDATE_CHANNEL))
        }
    }
}
