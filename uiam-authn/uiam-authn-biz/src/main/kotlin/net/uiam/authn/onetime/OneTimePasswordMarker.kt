package net.uiam.authn.onetime

import tools.jackson.databind.json.JsonMapper
import tools.jackson.module.kotlin.KotlinModule
import tools.jackson.module.kotlin.readValue
import java.time.OffsetDateTime

/**
 * PASSWORD 凭证行 `secret_metadata` 列上的一次性密码标记（D1）。
 *
 * 内容为 JSON（今天 PASSWORD 凭证不使用该列，清除即写 null）：
 * `{"one_time_password": {"issued_at": "<ISO-8601>", "expires_at": "<ISO-8601>",
 *   "issued_by": "<签发者 membership uuid>", "reason": "hr_issued"}}`
 *
 * 标记的存在与有效期由读取方解释：
 * - 未过期标记 + 口令匹配 → 登录入口统一 403 `password_change_required`（D5）；
 * - 过期标记 → 登录按普通「用户名或密码错误」处理（D4），改密端点同样答
 *   `invalid_credentials`（D6）。
 *
 * 该文件只承载标记 codec；明文/哈希不落日志（秘密卫生硬规则）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class OneTimePasswordMarker(
    val issuedAt: OffsetDateTime,
    val expiresAt: OffsetDateTime,
    val issuedBy: String?,
    val reason: String,
) {
    /** 过期判定（D4）：now ≥ expires_at 即过期。 */
    fun isExpired(now: OffsetDateTime = OffsetDateTime.now()): Boolean = !now.isBefore(expiresAt)
}

/**
 * 标记 JSON codec：读取宽松（缺列/坏 JSON/非对象一律 null = 无标记，登录按普通凭证处理），
 * 写出固定形状。mapper 与线上一致（Jackson 3 + KotlinModule，ISO-8601 时间文本）。
 */
object OneTimePasswordMarkerCodec {

    /** secret_metadata 内的标记键（D1 固定形状） */
    const val KEY = "one_time_password"

    /** reason 固定值：HR 签发（D1/D2） */
    const val REASON_HR_ISSUED = "hr_issued"

    private val mapper: JsonMapper = JsonMapper.builder()
        .addModule(KotlinModule.Builder().build())
        .build()

    /** D1 形状里的内层对象：wire 键为 snake_case，显式绑定（与写出键一致） */
    private data class Payload(
        @com.fasterxml.jackson.annotation.JsonProperty("issued_at")
        val issuedAt: OffsetDateTime?,
        @com.fasterxml.jackson.annotation.JsonProperty("expires_at")
        val expiresAt: OffsetDateTime?,
        @com.fasterxml.jackson.annotation.JsonProperty("issued_by")
        val issuedBy: String? = null,
        @com.fasterxml.jackson.annotation.JsonProperty("reason")
        val reason: String? = null,
    )

    fun write(marker: OneTimePasswordMarker): String = mapper.writeValueAsString(
        mapOf(
            KEY to linkedMapOf(
                "issued_at" to marker.issuedAt,
                "expires_at" to marker.expiresAt,
                "issued_by" to marker.issuedBy,
                "reason" to marker.reason,
            ),
        )
    )

    /** 无标记 / 无法解析 / 必要列缺失 → null（调用方按「无标记」处理，绝不抛出）。 */
    fun read(secretMetadata: String?): OneTimePasswordMarker? {
        if (secretMetadata.isNullOrBlank()) return null
        val payload = try {
            mapper.readValue<Map<String, Payload>>(secretMetadata)[KEY]
        } catch (_: Exception) {
            return null
        } ?: return null
        val issuedAt = payload.issuedAt ?: return null
        val expiresAt = payload.expiresAt ?: return null
        return OneTimePasswordMarker(
            issuedAt = issuedAt,
            expiresAt = expiresAt,
            issuedBy = payload.issuedBy,
            reason = payload.reason ?: REASON_HR_ISSUED,
        )
    }
}
