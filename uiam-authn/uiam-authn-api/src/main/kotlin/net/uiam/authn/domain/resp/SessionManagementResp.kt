package net.uiam.authn.domain.resp

import java.time.OffsetDateTime

/**
 * 会话管理响应类
 *
 * 用于系统管理和租户管理的会话功能
 *
 * @author UIAM Team
 * @since 2026-03-09
 */

/**
 * 系统会话响应（用于列表展示）
 */
data class SystemSessionResp(
    val userId: String,
    val sessionId: String,
    val deviceType: String,
    val deviceName: String,
    val ipAddress: String,
    /** 登录时间（ISO-8601，REST 标准 R2 §六.4：时间一律 ISO-8601） */
    val createdAt: OffsetDateTime,
    /** 最后活动时间（ISO-8601） */
    val lastActivityAt: OffsetDateTime,
    val location: String? = null,
    val userAgent: String? = null
)

/**
 * 在线用户响应（用于在线用户列表）
 */
data class OnlineUserResp(
    val id: String,
    val userId: String,
    val username: String,
    val realName: String?,
    val sessionId: String,
    val ipAddress: String?,
    val userAgent: String?,
    /** 登录时间（ISO-8601） */
    val loginTime: OffsetDateTime,
    /** 最后活动时间（ISO-8601） */
    val lastActivityTime: OffsetDateTime,
    val deviceType: String?,
    val browser: String?,
    val location: String?
)

/**
 * 会话统计响应
 */
data class SessionStatsResp(
    val totalSessions: Int,
    val uniqueUsers: Int,
    val byDeviceType: Map<String, Int>,
    val byLocation: Map<String, Int>,
    val recentLogins: Int
)
