package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.Min
import jakarta.validation.constraints.NotBlank

/**
 * 更新设备策略请求
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class DevicePolicyUpdateReq(
    /** 设备类型 */
    @field:NotBlank(message = "设备类型不能为空")
    @field:JsonProperty("device_type")
    val deviceType: String,

    /** 最大并发设备数（-1 表示不限制） */
    @field:Min(value = -1, message = "最大并发数不能小于-1")
    @field:JsonProperty("max_concurrent")
    val maxConcurrent: Int,

    /** 最大总设备数（-1 表示不限制） */
    @field:Min(value = -1, message = "最大总数不能小于-1")
    @field:JsonProperty("max_total")
    val maxTotal: Int,

    /** 超出限制时的策略 */
    @field:NotBlank(message = "踢出策略不能为空")
    @field:JsonProperty("kick_strategy")
    val kickStrategy: String,

    /** 空闲超时时间（分钟，0 表示不超时） */
    @field:Min(value = 0, message = "超时时间不能小于0")
    @field:JsonProperty("idle_timeout_minutes")
    val idleTimeoutMinutes: Int = 0,

    /** 是否启用 */
    @field:JsonProperty("is_enabled")
    val isEnabled: Boolean = true
)
