package net.uiam.authn.domain.entity

import java.time.Instant

/**
 * 应用密钥配置实体
 *
 * 为每个应用配置密钥轮换策略
 *
 * @author UIAM Team
 */
data class ApplicationKeyConfigEntity(
    var id: Long? = null,

    var uuid: String? = null,

    var appId: Long? = null,

    var rotationEnabled: Int,

    var rotationPeriodDays: Int,

    var rotationAdvanceDays: Int,

    var gracePeriodHours: Int,

    var keySize: Int,

    var algorithm: String,

    var createdBy: Long? = null,

    var updatedBy: Long? = null,

    var deletedBy: Long? = null,

    var createdAt: Instant? = null,

    var updatedAt: Instant? = null,

    var deletedAt: Instant? = null
) {

    companion object {
        const val DEFAULT_ROTATION_PERIOD_DAYS = 30
        const val DEFAULT_ROTATION_ADVANCE_DAYS = 7
        const val DEFAULT_GRACE_PERIOD_HOURS = 24
        const val DEFAULT_KEY_SIZE = 2048
        const val DEFAULT_ALGORITHM = "RS256"
    }
}