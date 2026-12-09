package net.uiam.audit.domain.entity

import java.time.OffsetDateTime

/**
 * 安全告警实体（异常登录/异地登录/暴力破解等安全事件）
 *
 * @author UIAM Team
 */
data class SecurityAlertEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long = 0,
    /** brute_force / abnormal_location / account_anomaly / privilege_escalation / ip_blacklist_hit */
    var alertType: String? = null,
    /** low / medium / high / critical */
    var severity: String = "medium",
    var identityId: Long? = null,
    var username: String? = null,
    var clientIp: String? = null,
    var location: String? = null,
    var userAgent: String? = null,
    var deviceId: String? = null,
    /** 告警详情（JSON） */
    var detail: String? = null,
    /** open / investigating / resolved / ignored */
    var status: String = "open",
    var handledBy: String? = null,
    var handledAt: OffsetDateTime? = null,
    var handleNote: String? = null,
    var occurredAt: OffsetDateTime? = null,
    var createdAt: OffsetDateTime? = null
)
