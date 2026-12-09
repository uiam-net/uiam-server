package net.uiam.agent.outbound.service

import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.stereotype.Component
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

data class OutboundOAuthStatePayload(
    val tenantId: Long = 0L,
    val membershipId: Long = 0L,
    val providerId: Long = 0L,
    val providerCode: String = "",
    val agentId: Long? = null,
    val codeVerifier: String? = null,
    val redirectUri: String? = null,
    val requestedScopes: List<String> = emptyList(),
    val expiresAtEpochSec: Long = 0L
)

@Component
open class OutboundOAuthStateStore(
    private val redisTemplateProvider: ObjectProvider<StringRedisTemplate>? = null
) {
    private val localStore = ConcurrentHashMap<String, OutboundOAuthStatePayload>()

    open fun save(state: String, payload: OutboundOAuthStatePayload, ttlSeconds: Long = STATE_TTL_SECONDS) {
        val withExpiry = payload.copy(expiresAtEpochSec = Instant.now().plusSeconds(ttlSeconds).epochSecond)
        val redis = runCatching { redisTemplateProvider?.ifAvailable }.getOrNull()
        if (redis != null) {
            val json = JacksonUtils.convertJsonStr(withExpiry)
            if (json != null) {
                runCatching {
                    redis.opsForValue().set(redisKey(state), json, Duration.ofSeconds(ttlSeconds))
                    return
                }
            }
        }
        localStore[state] = withExpiry
    }

    /** 单次原子消费：读取并立即删除，过期或不存在返回 null。 */
    open fun consume(state: String): OutboundOAuthStatePayload? {
        val redis = runCatching { redisTemplateProvider?.ifAvailable }.getOrNull()
        if (redis != null) {
            val raw = runCatching { redis.opsForValue().getAndDelete(redisKey(state)) }.getOrNull()
            if (raw != null) {
                val parsed = runCatching { JacksonUtils.parseObject(raw, OutboundOAuthStatePayload::class.java) }.getOrNull()
                if (parsed != null && parsed.expiresAtEpochSec >= Instant.now().epochSecond) {
                    return parsed
                }
                return null
            }
        }
        val local = localStore.remove(state) ?: return null
        if (local.expiresAtEpochSec < Instant.now().epochSecond) return null
        return local
    }

    companion object {
        const val STATE_TTL_SECONDS = 600L
        private fun redisKey(state: String) = "uiam:agent:outbound:state:$state"
    }
}
