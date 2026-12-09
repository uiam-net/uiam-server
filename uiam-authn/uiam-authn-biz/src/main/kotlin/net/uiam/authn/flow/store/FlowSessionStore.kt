package net.uiam.authn.flow.store

import org.slf4j.LoggerFactory
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.context.annotation.Configuration
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

/**
 * 认证 flow 会话存储抽象（spec §六）
 *
 * 引擎（Task 9/10）通过本接口读写 [FlowSessionState]；生产实现 [RedisFlowSessionStore]，
 * 单测/引擎测试用 [InMemoryFlowSessionStore]。
 *
 * TTL 语义：`slidingTtl` 为滑动过期（每次 create/save 续期），会话另有
 * [FlowSessionState.hardExpiresAt] 总寿命硬上限（由引擎判断，存储层只管滑动 TTL）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
interface FlowSessionStore {
    /** 创建会话（token 重复时按实现语义覆写） */
    fun create(state: FlowSessionState, slidingTtl: Duration)

    /** 读取会话；不存在 / 已过滑动 TTL 时返回 null（Redis 侧 JSON 损坏同样按不存在处理） */
    fun load(token: String): FlowSessionState?

    /** 覆写并续期（与 Redis `SET key json ttl` 同语义：键已过期/不存在时等效重建） */
    fun save(state: FlowSessionState, slidingTtl: Duration)

    /** 删除会话（幂等） */
    fun delete(token: String)
}

/**
 * 内存实现——仅用于单元测试与引擎测试（无 Redis 依赖、无 Spring 注解）。
 *
 * `ConcurrentHashMap` 存状态，[expiresAt] 存滑动过期时刻；`load` 先判过期，
 * 过期即 remove 并返回 null。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
class InMemoryFlowSessionStore : FlowSessionStore {
    private val sessions = ConcurrentHashMap<String, FlowSessionState>()
    private val expiresAt: MutableMap<String, Instant> = ConcurrentHashMap()

    override fun create(state: FlowSessionState, slidingTtl: Duration) {
        sessions[state.flowToken] = state
        expiresAt[state.flowToken] = Instant.now().plus(slidingTtl)
    }

    override fun load(token: String): FlowSessionState? {
        val expiry = expiresAt[token] ?: return null
        if (!expiry.isAfter(Instant.now())) {
            sessions.remove(token)
            expiresAt.remove(token)
            return null
        }
        return sessions[token]
    }

    override fun save(state: FlowSessionState, slidingTtl: Duration) {
        // 覆写并续期——与 Redis SET key json ttl 同语义
        create(state, slidingTtl)
    }

    override fun delete(token: String) {
        sessions.remove(token)
        expiresAt.remove(token)
    }
}

/**
 * Redis 实现——flow 会话的默认生产实现（spec §六）
 *
 * 范式照抄 [net.uiam.authn.service.MfaPendingTokenService]：
 * - Redis Key：`authn:flow:{token}` = [FlowSessionState] JSON，TTL = 滑动过期时长；
 * - 序列化：Jackson 3（tools.jackson 命名空间）`JsonMapper.builder().findAndAddModules().build()`，
 *   ServiceLoader 注册的 KotlinModule 支持 data class / Kotlin 可变集合，java.time 即时序列化；
 * - `load` 反序列化失败按会话不存在处理（返回 null + warn），不阻塞用户重开新会话。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Service
class RedisFlowSessionStore(
    private val redisTemplate: RedisTemplate<String, String>,
) : FlowSessionStore {
    private val logger = LoggerFactory.getLogger(RedisFlowSessionStore::class.java)

    /** Kotlin data class 序列化：Jackson 3 + ServiceLoader 注册的 KotlinModule */
    private val objectMapper: ObjectMapper = JsonMapper.builder().findAndAddModules().build()

    override fun create(state: FlowSessionState, slidingTtl: Duration) {
        redisTemplate.opsForValue()
            .set(KEY_PREFIX + state.flowToken, objectMapper.writeValueAsString(state), slidingTtl)
    }

    override fun load(token: String): FlowSessionState? {
        val value = redisTemplate.opsForValue().get(KEY_PREFIX + token) ?: return null
        return runCatching { objectMapper.readValue(value, FlowSessionState::class.java) }
            .onFailure { logger.warn("Flow session value corrupted: {}", it.message) }
            .getOrNull()
    }

    override fun save(state: FlowSessionState, slidingTtl: Duration) {
        // 覆写并续期
        create(state, slidingTtl)
    }

    override fun delete(token: String) {
        redisTemplate.delete(KEY_PREFIX + token)
    }

    companion object {
        /** 会话 key 前缀（仓内 Redis key 惯例：冒号分层） */
        private const val KEY_PREFIX = "authn:flow:"
    }
}

/**
 * 认证 flow 引擎配置属性（spec §六）
 *
 * - `uiam.security.authn-flow.sliding-ttl`：会话滑动过期，默认 15 分钟；
 * - `uiam.security.authn-flow.hard-ttl`：会话总寿命硬上限，默认 60 分钟；
 * - `uiam.security.authn-flow.max-stage-retries`：单 stage 失败重试上限，超出终止 flow，默认 5。
 *
 * 注册形态说明：字段按 brief 契约用不可变 `val`，@Component 形态要求 var 走 JavaBean 绑定
 * （见 [net.uiam.authn.config.MfaProperties]），故跟随仓内 val 型属性的既有先例
 * （`JooqTenantIsolationConfig` 的 `TenantFilterProperties`）：@ConfigurationProperties +
 * [FlowEnginePropertiesRegistration] 的 @EnableConfigurationProperties 注册。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@ConfigurationProperties(prefix = "uiam.security.authn-flow")
data class FlowEngineProperties(
    /** 会话滑动过期时长（每次交互续期） */
    val slidingTtl: Duration = Duration.ofMinutes(15),
    /** 会话总寿命硬上限 */
    val hardTtl: Duration = Duration.ofMinutes(60),
    /** 单 stage 最大失败重试次数，超出终止 flow */
    val maxStageRetries: Int = 5,
)

/**
 * [FlowEngineProperties] 的注册载体（组件扫描根 `net.uiam` 覆盖本包）
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(FlowEngineProperties::class)
class FlowEnginePropertiesRegistration
