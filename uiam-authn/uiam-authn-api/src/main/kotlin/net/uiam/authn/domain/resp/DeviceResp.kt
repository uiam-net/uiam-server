package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty

import java.time.OffsetDateTime

/**
 * 设备响应
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class DeviceResp(
    /** 设备ID */
    @field:JsonProperty("id")
    val id: String,

    /** 内部主键ID */
    @field:JsonIgnore
    val internalId: Long? = null,

    /** 用户ID */
    @field:JsonProperty("user_id")
    val userId: String,

    /** 内部用户ID */
    @field:JsonIgnore
    val internalUserId: Long? = null,

    /** 设备类型 */
    @field:JsonProperty("device_type")
    val deviceType: String,

    /** 设备唯一标识 */
    @field:JsonProperty("device_id")
    val deviceId: String,

    /** 设备名称 */
    @field:JsonProperty("device_name")
    val deviceName: String,

    /** User-Agent */
    @field:JsonProperty("user_agent")
    val userAgent: String,

    /** 设备指纹 */
    @field:JsonProperty("device_fingerprint")
    val deviceFingerprint: String,

    /** IP 地址 */
    @field:JsonProperty("ip_address")
    val ipAddress: String,

    /** 设备位置 */
    @field:JsonProperty("location")
    val location: String?,

    /** 是否当前设备 */
    @field:JsonProperty("is_current")
    val isCurrent: Boolean,

    /** 是否已信任（跳过 MFA） */
    @field:JsonProperty("is_trusted")
    val isTrusted: Boolean,

    /** 最后活跃时间 */
    @field:JsonProperty("last_active_at")
    val lastActiveAt: OffsetDateTime?,

    /** 是否已吊销 */
    @field:JsonProperty("is_revoked")
    val isRevoked: Boolean,

    /** 吊销时间 */
    @field:JsonProperty("revoked_at")
    val revokedAt: OffsetDateTime?,

    /** 吊销原因 */
    @field:JsonProperty("revoked_reason")
    val revokedReason: String?,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime?
)
