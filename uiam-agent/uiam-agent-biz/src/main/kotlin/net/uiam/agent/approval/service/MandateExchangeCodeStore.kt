package net.uiam.agent.approval.service

import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.stereotype.Component
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/**
 * 审批完成回调关联上下文（approval_id ↔ biz_ref / call_id）与 60s 一次性 Mandate 换取码存储（Batch 2B）。
 *
 * 安全设计：
 * - `agent.approval.decided` Webhook 载荷绝不直接明文下发 `mandate_token`，仅下发 60s 单次有效
 *   `mandate_exchange_code`；受信任 Broker 凭 M2M 凭证调 `POST /v1/broker/mandates/exchange` 原子换取。
 * - 优先使用 Redis（多实例共享 + 自动过期）；无 Redis 时回落本地 ConcurrentHashMap（便于单测与单机）。
 */
@Component
open class MandateExchangeCodeStore(
    redisProvider: ObjectProvider<StringRedisTemplate>? = null
) {
    private val redis: StringRedisTemplate? = runCatching { redisProvider?.ifAvailable }.getOrNull()
    private val secureRandom = SecureRandom()

    data class ApprovalCorrelation(
        val bizRef: String? = null,
        val callId: String? = null,
        val expiresAtEpoch: Long = 0L
    )

    data class StoredMandateExchange(
        val tenantId: Long = 0L,
        val approvalId: String = "",
        val mandateToken: String = "",
        val mandateExpiresAtEpoch: Long = 0L,
        val toolName: String = "",
        val actionArgsHash: String = "",
        val codeExpiresAtEpoch: Long = 0L
    )

    private val localCorrelations = ConcurrentHashMap<String, ApprovalCorrelation>()
    private val localCodes = ConcurrentHashMap<String, StoredMandateExchange>()

    companion object {
        const val DEFAULT_CODE_TTL_SECONDS = 60L
        const val DEFAULT_CORRELATION_TTL_SECONDS = 1_800L
        private const val CORR_KEY_PREFIX = "uiam:agent:approval:corr:"
        private const val CODE_KEY_PREFIX = "uiam:agent:mandate:code:"
    }

    open fun saveCorrelation(tenantId: Long, approvalUuid: String, bizRef: String?, callId: String?) {
        if (bizRef.isNullOrBlank() && callId.isNullOrBlank()) return
        val now = Instant.now().epochSecond
        val corr = ApprovalCorrelation(
            bizRef = bizRef?.trim()?.takeIf { it.isNotEmpty() },
            callId = callId?.trim()?.takeIf { it.isNotEmpty() },
            expiresAtEpoch = now + DEFAULT_CORRELATION_TTL_SECONDS
        )
        val key = "$CORR_KEY_PREFIX$tenantId:$approvalUuid"
        val r = redis
        if (r != null) {
            val json = JacksonUtils.convertJsonStr(corr)
            if (json != null && runCatching {
                    r.opsForValue().set(key, json, Duration.ofSeconds(DEFAULT_CORRELATION_TTL_SECONDS))
                }.isSuccess
            ) {
                return
            }
        }
        localCorrelations[key] = corr
    }

    open fun getCorrelation(tenantId: Long, approvalUuid: String): ApprovalCorrelation? {
        val key = "$CORR_KEY_PREFIX$tenantId:$approvalUuid"
        val r = redis
        if (r != null) {
            val raw = runCatching { r.opsForValue().get(key) }.getOrNull()
            if (!raw.isNullOrBlank()) {
                return runCatching { JacksonUtils.parseObject(raw, ApprovalCorrelation::class.java) }.getOrNull()
            }
        }
        val local = localCorrelations[key] ?: return null
        if (Instant.now().epochSecond >= local.expiresAtEpoch) {
            localCorrelations.remove(key)
            return null
        }
        return local
    }

    open fun issueExchangeCode(
        tenantId: Long,
        approvalId: String,
        mandateToken: String,
        mandateExpiresAt: OffsetDateTime,
        toolName: String,
        actionArgsHash: String,
        ttlSeconds: Long = DEFAULT_CODE_TTL_SECONDS
    ): String {
        val bytes = ByteArray(24)
        secureRandom.nextBytes(bytes)
        val code = "mxc_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
        val now = Instant.now().epochSecond
        val stored = StoredMandateExchange(
            tenantId = tenantId,
            approvalId = approvalId,
            mandateToken = mandateToken,
            mandateExpiresAtEpoch = mandateExpiresAt.toEpochSecond(),
            toolName = toolName,
            actionArgsHash = actionArgsHash,
            codeExpiresAtEpoch = now + ttlSeconds
        )
        val key = "$CODE_KEY_PREFIX$tenantId:$code"
        val r = redis
        if (r != null) {
            val json = JacksonUtils.convertJsonStr(stored)
            if (json != null && runCatching {
                    r.opsForValue().set(key, json, Duration.ofSeconds(ttlSeconds))
                }.isSuccess
            ) {
                return code
            }
        }
        localCodes[key] = stored
        return code
    }

    /** 原子消费一次性换取码；不存在/已消费/已过期均返回 null。 */
    open fun consumeExchangeCode(tenantId: Long, code: String): StoredMandateExchange? {
        val trimmed = code.trim()
        if (trimmed.isEmpty()) return null
        val key = "$CODE_KEY_PREFIX$tenantId:$trimmed"
        val now = Instant.now().epochSecond
        val r = redis
        if (r != null) {
            val raw = runCatching { r.opsForValue().getAndDelete(key) }.getOrNull()
            if (!raw.isNullOrBlank()) {
                val parsed = runCatching { JacksonUtils.parseObject(raw, StoredMandateExchange::class.java) }.getOrNull()
                if (parsed != null && now < parsed.codeExpiresAtEpoch) return parsed
                return null
            }
        }
        val removed = localCodes.remove(key) ?: return null
        if (now >= removed.codeExpiresAtEpoch) return null
        return removed
    }

    fun toOffsetDateTime(epochSecond: Long): OffsetDateTime =
        Instant.ofEpochSecond(epochSecond).atOffset(ZoneOffset.UTC)
}
