package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 设备策略检查结果
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class DevicePolicyCheckResp(
    /** 是否允许登录 */
    @field:JsonProperty("allowed")
    val allowed: Boolean,

    /** 拒绝原因（如果不允许） */
    @field:JsonProperty("rejection_reason")
    val rejectionReason: String? = null,

    /** 是否需要踢出旧设备 */
    @field:JsonProperty("should_kick_old_device")
    val shouldKickOldDevice: Boolean = false,

    /** 需要踢出的设备ID列表 */
    @field:JsonProperty("devices_to_kick")
    val devicesToKick: List<String> = emptyList(),

    /** 当前活动设备数 */
    @field:JsonProperty("active_device_count")
    val activeDeviceCount: Int = 0,

    /** 设备上限 */
    @field:JsonProperty("device_limit")
    val deviceLimit: Int = 0
) {
    companion object {
        /**
         * 创建允许结果
         */
        fun allowed(): DevicePolicyCheckResp {
            return DevicePolicyCheckResp(
                allowed = true,
                activeDeviceCount = 0,
                deviceLimit = 0
            )
        }

        /**
         * 创建允许但需要踢出旧设备的结果
         */
        fun allowedWithKick(devicesToKick: List<String>): DevicePolicyCheckResp {
            return DevicePolicyCheckResp(
                allowed = true,
                shouldKickOldDevice = true,
                devicesToKick = devicesToKick
            )
        }

        /**
         * 创建拒绝结果
         */
        fun rejected(reason: String): DevicePolicyCheckResp {
            return DevicePolicyCheckResp(
                allowed = false,
                rejectionReason = reason
            )
        }
    }
}
