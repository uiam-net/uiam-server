package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

import java.time.OffsetDateTime

/**
 * 设备策略响应
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class DevicePolicyResp(
    /** 策略ID */
    @field:JsonProperty("id")
    val id: String,

    /** 设备类型 */
    @field:JsonProperty("device_type")
    val deviceType: String,

    /** 设备类型名称 */
    @field:JsonProperty("device_type_name")
    val deviceTypeName: String,

    /** 最大并发设备数 */
    @field:JsonProperty("max_concurrent")
    val maxConcurrent: Int,

    /** 最大总设备数 */
    @field:JsonProperty("max_total")
    val maxTotal: Int,

    /** 踢出策略 */
    @field:JsonProperty("kick_strategy")
    val kickStrategy: String,

    /** 踢出策略名称 */
    @field:JsonProperty("kick_strategy_name")
    val kickStrategyName: String,

    /** 空闲超时时间（分钟） */
    @field:JsonProperty("idle_timeout_minutes")
    val idleTimeoutMinutes: Int,

    /** 是否启用 */
    @field:JsonProperty("is_enabled")
    val isEnabled: Boolean,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime?,

    /** 更新时间 */
    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime?
) {
    companion object {
        // 设备类型常量
        const val DEVICE_TYPE_IOS = "ios"
        const val DEVICE_TYPE_ANDROID = "android"
        const val DEVICE_TYPE_WEB = "web"
        const val DEVICE_TYPE_DESKTOP = "desktop"

        // 踢出策略常量
        const val KICK_STRATEGY_OLDEST = "oldest"
        const val KICK_STRATEGY_NEWEST = "newest"
        const val KICK_STRATEGY_ALL = "all"
    }
}

/**
 * 判断是否应该拒绝新登录
 */
fun DevicePolicyResp.shouldRejectNewLogin(): Boolean = kickStrategy == DevicePolicyResp.KICK_STRATEGY_NEWEST

/**
 * 判断是否应该踢出旧设备
 */
fun DevicePolicyResp.shouldKickOldDevices(): Boolean =
    kickStrategy == DevicePolicyResp.KICK_STRATEGY_OLDEST || kickStrategy == DevicePolicyResp.KICK_STRATEGY_ALL
