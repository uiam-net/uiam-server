package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * 设备策略实体
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class DevicePolicyEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 设备类型 */
    var deviceType: String? = null,

    /** 最大并发设备数 */
    var maxConcurrent: Int = 1,

    /** 最大总设备数 */
    var maxTotal: Int = 5,

    /** 踢出策略 */
    var kickStrategy: String = "oldest",

    /** 空闲超时时间（分钟） */
    var idleTimeoutMinutes: Int = 0,

    /** 是否启用 */
    var isEnabled: Boolean = true,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null
) {
    companion object {
        const val DEVICE_TYPE_IOS = "ios"
        const val DEVICE_TYPE_ANDROID = "android"
        const val DEVICE_TYPE_WEB = "web"
        const val DEVICE_TYPE_DESKTOP = "desktop"

        const val KICK_STRATEGY_OLDEST = "oldest"
        const val KICK_STRATEGY_NEWEST = "newest"
        const val KICK_STRATEGY_ALL = "all"

        fun defaultIosPolicy() = DevicePolicyEntity(
            deviceType = DEVICE_TYPE_IOS,
            maxConcurrent = 1,
            maxTotal = 3,
            kickStrategy = KICK_STRATEGY_OLDEST,
            idleTimeoutMinutes = 0,
            isEnabled = true
        )

        fun defaultAndroidPolicy() = DevicePolicyEntity(
            deviceType = DEVICE_TYPE_ANDROID,
            maxConcurrent = 1,
            maxTotal = 3,
            kickStrategy = KICK_STRATEGY_OLDEST,
            idleTimeoutMinutes = 0,
            isEnabled = true
        )

        fun defaultWebPolicy() = DevicePolicyEntity(
            deviceType = DEVICE_TYPE_WEB,
            maxConcurrent = 3,
            maxTotal = 5,
            kickStrategy = KICK_STRATEGY_OLDEST,
            idleTimeoutMinutes = 30,
            isEnabled = true
        )
    }

    fun isPolicyEnabled(): Boolean = isEnabled

    fun hasLimit(): Boolean = maxTotal > 0 || maxConcurrent > 0

    fun isUnlimitedConcurrent(): Boolean = maxConcurrent <= 0

    fun shouldKickOldDevices(): Boolean = kickStrategy == KICK_STRATEGY_OLDEST || kickStrategy == KICK_STRATEGY_ALL

    fun shouldKickAllSameType(): Boolean = kickStrategy == KICK_STRATEGY_ALL

    fun shouldRejectNewLogin(): Boolean = kickStrategy == KICK_STRATEGY_NEWEST

    fun hasIdleTimeout(): Boolean = idleTimeoutMinutes > 0
}
