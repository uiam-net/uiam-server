package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty

import java.time.OffsetDateTime

/**
 * 用户设备响应
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class UserDeviceResp(
    /** 设备ID */
    @field:JsonProperty("id")
    val id: String,

    /** 内部主键ID */
    @field:JsonIgnore
    val internalId: Long? = null,

    /** 设备类型 */
    @field:JsonProperty("device_type")
    val deviceType: String,

    /** 设备类型名称 */
    @field:JsonProperty("device_type_name")
    val deviceTypeName: String,

    /** 设备名称 */
    @field:JsonProperty("device_name")
    val deviceName: String?,

    /** 是否当前设备 */
    @field:JsonProperty("is_current")
    val isCurrent: Boolean,

    /** 最后活跃时间 */
    @field:JsonProperty("last_active_at")
    val lastActiveAt: OffsetDateTime?,

    /** IP 地址 */
    @field:JsonProperty("ip_address")
    val ipAddress: String?,

    /** 设备位置 */
    @field:JsonProperty("location")
    val location: String?,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime?,

    /** 更新时间 */
    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime?,

    /** 是否已吊销 */
    @field:JsonProperty("is_revoked")
    val isRevoked: Boolean,

    /** 吊销原因 */
    @field:JsonProperty("revoked_reason")
    val revokedReason: String?,

    /** 吊销时间 */
    @field:JsonProperty("revoked_at")
    val revokedAt: OffsetDateTime?,

    /** 设备指纹 */
    @field:JsonProperty("device_fingerprint")
    val deviceFingerprint: String?,

    /** 是否为信任设备 */
    @field:JsonProperty("is_trusted")
    val isTrusted: Boolean
)
