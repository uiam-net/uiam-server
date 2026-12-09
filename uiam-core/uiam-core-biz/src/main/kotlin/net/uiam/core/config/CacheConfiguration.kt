package net.uiam.core.config

import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean
import org.springframework.cache.CacheManager
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.data.redis.cache.RedisCacheConfiguration
import org.springframework.data.redis.cache.RedisCacheManager
import org.springframework.data.redis.connection.RedisConnectionFactory
import org.springframework.data.redis.serializer.RedisSerializationContext
import org.springframework.data.redis.serializer.StringRedisSerializer
import java.time.Duration

/**
 * 缓存配置
 *
 * 配置基于 Redis 的缓存管理器
 * unilibs-redis 启用了 @EnableCaching,所以需要提供 CacheManager Bean
 *
 * @author UIAM Team
 */
@Configuration
class CacheConfiguration {

    companion object {
        /**
         * 权限相关缓存的独立 TTL（5 分钟）。
         *
         * 这些缓存有变更点失效（authz 的 PermissionCacheManagementService），但失效
         * 只覆盖已知变更通道；5 分钟 TTL 是兜底上界——绕过通道的变更（手工改库等）
         * 最长 5 分钟后自然过期，而不是全局默认的 1 小时。
         */
        private val AUTHZ_CACHE_TTL: Duration = Duration.ofMinutes(5)
        private val AUTHZ_CACHE_NAMES = setOf(
            "user:roles", "user:dataScope", "user:permissions", "permission:check"
        )
    }

    /**
     * 配置 RedisCacheManager
     *
     * 使用 Redis 作为缓存存储
     * - Key 使用 String 序列化
     * - Value 使用 JSON 序列化 (使用默认的 JDK 序列化器)
     * - 默认 TTL 1小时；权限缓存独立 5 分钟
     */
    @Bean
    @ConditionalOnMissingBean(CacheManager::class)
    fun cacheManager(redisConnectionFactory: RedisConnectionFactory): CacheManager {
        // 默认缓存配置
        val defaultConfig = RedisCacheConfiguration.defaultCacheConfig()
            // 设置默认 TTL 为 1 小时
            .entryTtl(Duration.ofHours(1))
            // Key 使用 String 序列化
            .serializeKeysWith(
                RedisSerializationContext.SerializationPair.fromSerializer(StringRedisSerializer())
            )
            // 不缓存 null 值
            .disableCachingNullValues()

        val authzCacheConfig = defaultConfig.entryTtl(AUTHZ_CACHE_TTL)

        // 构建并返回 RedisCacheManager
        return RedisCacheManager.builder(redisConnectionFactory)
            .cacheDefaults(defaultConfig)
            .withInitialCacheConfigurations(
                AUTHZ_CACHE_NAMES.associateWith { authzCacheConfig }
            )
            // 启用事务支持
            .transactionAware()
            .build()
    }
}
