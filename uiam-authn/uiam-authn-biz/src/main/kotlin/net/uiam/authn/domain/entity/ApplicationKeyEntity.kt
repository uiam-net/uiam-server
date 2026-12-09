package net.uiam.authn.domain.entity

import java.time.Instant

/**
 * 应用密钥实体
 *
 * 用于管理应用级的 JWT 密钥对，支持密钥轮换
 *
 * @author UIAM Team
 */
data class ApplicationKeyEntity(
    var id: Long? = null,

    var uuid: String? = null,

    var appId: Long? = null,

    val kid: String,

    val privateKeyEncrypted: String,

    val publicKey: String,

    val algorithm: String,

    var useStatus: String,

    var priority: Int,

    val keyType: String,

    val rotationEnabled: Int,

    val rotationPeriodDays: Int,

    var activatedAt: Instant?,

    var retiredAt: Instant?,

    var expiredAt: Instant?,

    var createdBy: Long? = null,

    var updatedBy: Long? = null,

    var deletedBy: Long? = null,

    var createdAt: Instant? = null,

    var updatedAt: Instant? = null,

    var deletedAt: Instant? = null
) {

    enum class KeyStatus(val value: String) {
        FUTURE("FUTURE"),
        ACTIVE("ACTIVE"),
        PASSIVE("PASSIVE"),
        OBSOLETE("OBSOLETE");

        companion object {
            fun fromValue(value: String): KeyStatus {
                return entries.find { it.value == value }
                    ?: throw IllegalArgumentException("Invalid key status: $value")
            }
        }
    }

    enum class KeyType(val value: String) {
        AUTO("AUTO"),
        MANUAL("MANUAL");

        companion object {
            fun fromValue(value: String): KeyType {
                return entries.find { it.value == value }
                    ?: throw IllegalArgumentException("Invalid key type: $value")
            }
        }
    }

    fun isVisible(): Boolean {
        return deletedAt == null && (
            useStatus == KeyStatus.ACTIVE.value ||
            useStatus == KeyStatus.PASSIVE.value ||
            useStatus == KeyStatus.FUTURE.value
        )
    }

    fun canSign(): Boolean {
        return deletedAt == null && useStatus == KeyStatus.ACTIVE.value
    }

    fun canVerify(): Boolean {
        return deletedAt == null && (
            useStatus == KeyStatus.ACTIVE.value ||
            useStatus == KeyStatus.PASSIVE.value
        )
    }

    fun isAutoRotated(): Boolean {
        return keyType == KeyType.AUTO.value && rotationEnabled == 1
    }

    fun isObsolete(now: Instant = Instant.now()): Boolean {
        val expiredTime = expiredAt ?: return false
        return expiredTime.isBefore(now)
    }

    fun shouldRotate(now: Instant = Instant.now()): Boolean {
        if (!isAutoRotated()) return false
        val retireTime = retiredAt ?: return false
        val daysUntilRotation = java.time.Duration.between(now, retireTime).toDays()
        return daysUntilRotation <= 7 // 提前7天轮换
    }
}