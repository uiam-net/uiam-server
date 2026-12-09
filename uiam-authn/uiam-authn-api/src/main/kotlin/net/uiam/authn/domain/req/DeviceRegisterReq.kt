package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank

/**
 * 设备注册请求
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class DeviceRegisterReq(
    /** 设备类型（ios/android/web/desktop） */
    @field:NotBlank(message = "设备类型不能为空")
    @field:JsonProperty("device_type")
    val deviceType: String,

    /** 设备唯一标识（可选，如为空则自动生成） */
    @field:JsonProperty("device_id")
    val deviceId: String? = null,

    /** 设备名称（可选，如为空则自动生成） */
    @field:JsonProperty("device_name")
    val deviceName: String? = null,

    /** User-Agent */
    @field:NotBlank(message = "User-Agent不能为空")
    @field:JsonProperty("user_agent")
    val userAgent: String,

    /** IP 地址 */
    @field:NotBlank(message = "IP地址不能为空")
    @field:JsonProperty("ip_address")
    val ipAddress: String,

    /** 屏幕宽度（可选） */
    @field:JsonProperty("screen_width")
    val screenWidth: Int? = null,

    /** 屏幕高度（可选） */
    @field:JsonProperty("screen_height")
    val screenHeight: Int? = null,

    /** 时区（可选） */
    @field:JsonProperty("timezone")
    val timezone: String? = null,

    /** 语言（可选） */
    @field:JsonProperty("language")
    val language: String? = null,

    /** 平台（可选） */
    @field:JsonProperty("platform")
    val platform: String? = null,

    /** 设备位置（可选） */
    @field:JsonProperty("location")
    val location: String? = null,

    /** 是否信任此设备（跳过 MFA） */
    @field:JsonProperty("is_trusted")
    val isTrusted: Boolean = false
)
