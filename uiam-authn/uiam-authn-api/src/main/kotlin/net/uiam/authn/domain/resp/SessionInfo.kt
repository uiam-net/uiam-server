package net.uiam.authn.domain.resp

import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 会话信息
 *
 * 所有字段均为可空类型，防御 Redis 中旧版本会话数据缺失字段的情况。
 * Jackson 反序列化时遇到缺失字段会传入 null，Kotlin 非空参数会导致构造失败。
 *
 * @author UIAM Team
 */
data class SessionInfo(
    /** 设备类型 */
    val deviceType: String? = "desktop",

    /** 设备名称 */
    val deviceName: String? = "Unknown Device",

    /** IP 地址 */
    val ipAddress: String? = "",

    /** 用户代理 */
    val userAgent: String? = "",

    /** 登录时间（epoch 毫秒；存储模型内部格式，出网 Resp 转 ISO-8601） */
    val createdAt: Long? = System.currentTimeMillis(),

    /** 最后活动时间（epoch 毫秒；存储模型内部格式，出网 Resp 转 ISO-8601） */
    val lastActivityAt: Long? = System.currentTimeMillis(),

    /** 地理位置 */
    val location: String? = null
)

/**
 * epoch 毫秒 → UTC OffsetDateTime（出网 ISO-8601 转换；存储面保持 Long 以兼容 Redis 存量会话）
 */
fun Long?.epochMsToUtcOrDefault(): OffsetDateTime =
    Instant.ofEpochMilli(this ?: System.currentTimeMillis()).atOffset(ZoneOffset.UTC)

/**
 * 会话数据
 *
 * @author UIAM Team
 */
data class SessionData(
    val sessionId: String,
    val sessionInfo: SessionInfo
)
