package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * 用户设备实体
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class UserDeviceEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 用户ID */
    var userId: Long? = null,

    /** 设备类型 */
    var deviceType: String? = null,

    /** 设备唯一标识 */
    var deviceId: String? = null,

    /** 设备名称 */
    var deviceName: String? = null,

    /** 用户代理字符串 */
    var userAgent: String? = null,

    /** 设备指纹（用于浏览器识别） */
    var deviceFingerprint: String? = null,

    /** IP 地址 */
    var ipAddress: String? = null,

    /** 设备位置 */
    var location: String? = null,

    /** 是否当前设备 */
    var isCurrent: Boolean = false,

    /** 是否为信任设备（信任设备可跳过 MFA） */
    var isTrusted: Boolean = false,

    /** 最后活跃时间 */
    var lastActiveAt: OffsetDateTime? = null,

    /** 是否已吊销 */
    var isRevoked: Boolean = false,

    /** 吊销时间 */
    var revokedAt: OffsetDateTime? = null,

    /** 吊销原因 */
    var revokedReason: String? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null
) {
    companion object {
        /** 设备类型：iOS */
        const val DEVICE_TYPE_IOS = "ios"

        /** 设备类型：Android */
        const val DEVICE_TYPE_ANDROID = "android"

        /** 设备类型：Web 浏览器 */
        const val DEVICE_TYPE_WEB = "web"

        /** 设备类型：桌面应用 */
        const val DEVICE_TYPE_DESKTOP = "desktop"

        /** 吊销原因：登录限制 */
        const val REVOKED_REASON_LOGIN_LIMIT = "login_limit"

        /** 吊销原因：用户手动 */
        const val REVOKED_REASON_USER_MANUAL = "user_manual"

        /** 吊销原因：管理员强制 */
        const val REVOKED_REASON_ADMIN_FORCE = "admin_force"

        /** 吊销原因：安全原因 */
        const val REVOKED_REASON_SECURITY = "security"

        /** 踢出策略：踢出最旧的设备 */
        const val KICK_STRATEGY_OLDEST = "oldest"

        /** 踢出策略：拒绝新登录 */
        const val KICK_STRATEGY_NEWEST = "newest"

        /** 踢出策略：踢出所有同类型设备 */
        const val KICK_STRATEGY_ALL = "all"
    }

    /**
     * 是否为活跃设备（未吊销且最近活跃）
     */
    fun isActive(): Boolean {
        return !isRevoked && lastActiveAt != null
    }

    /**
     * 是否为移动设备
     */
    fun isMobile(): Boolean {
        return deviceType == DEVICE_TYPE_IOS || deviceType == DEVICE_TYPE_ANDROID
    }

    /**
     * 是否为 Web 设备
     */
    fun isWeb(): Boolean {
        return deviceType == DEVICE_TYPE_WEB
    }
}
