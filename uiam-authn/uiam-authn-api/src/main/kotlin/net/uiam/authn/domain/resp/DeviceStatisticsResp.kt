package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 设备统计响应
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class DeviceStatisticsResp(
    /** 总设备数 */
    @field:JsonProperty("total_devices")
    val totalDevices: Int,

    /** 活跃设备数 */
    @field:JsonProperty("active_devices")
    val activeDevices: Int,

    /** 已吊销设备数 */
    @field:JsonProperty("revoked_devices")
    val revokedDevices: Int,

    /** 按类型分组的设备数量 */
    @field:JsonProperty("devices_by_type")
    val devicesByType: Map<String, Int>,

    /** 当前设备信息 */
    @field:JsonProperty("current_device")
    val currentDevice: UserDeviceResp?
)
