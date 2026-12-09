package net.uiam.authn.domain.resp

import java.time.OffsetDateTime

/**
 * 用户自助会话响应
 *
 * 用于 /v1/profile/sessions 端点
 */
data class UserSessionResp(
    val id: String,
    val ip: String,
    val location: String?,
    val userAgent: String?,
    val deviceName: String,
    /** 登录时间（ISO-8601，REST 标准 R2 §六.4） */
    val loginAt: OffsetDateTime,
    /** 最后活跃时间（ISO-8601） */
    val lastActiveAt: OffsetDateTime,
    val isCurrent: Boolean
)
