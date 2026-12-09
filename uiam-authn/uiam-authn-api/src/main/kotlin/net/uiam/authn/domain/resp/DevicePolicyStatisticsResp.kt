package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 设备策略统计响应
 *
 * @author UIAM Team
 * @since 2026-02-17
 */
data class DevicePolicyStatisticsResp(
    @field:JsonProperty("tenant_id")
    val tenantId: String,
    @field:JsonProperty("total_devices")
    val totalDevices: Int,
    @field:JsonProperty("active_devices")
    val activeDevices: Int,
    @field:JsonProperty("devices_by_type")
    val devicesByType: DevicesByType,
    @field:JsonProperty("policies")
    val policies: List<DevicePolicyResp>
)

/**
 * 按类型分组的设备数量
 *
 * @author UIAM Team
 * @since 2026-02-17
 */
data class DevicesByType(
    @field:JsonProperty("ios")
    val ios: Int,
    @field:JsonProperty("android")
    val android: Int,
    @field:JsonProperty("web")
    val web: Int,
    @field:JsonProperty("desktop")
    val desktop: Int
)
