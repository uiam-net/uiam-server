package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * Webhook 订阅实体
 *
 * @author UIAM Team
 */
data class WebhookEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long = 0,
    var name: String? = null,
    var url: String? = null,
    /** 订阅事件列表（JSON 数组字符串） */
    var events: String? = null,
    var secret: String? = null,
    /** 自定义请求头（JSON） */
    var headers: String? = null,
    var contentType: String = "application/json",
    var timeoutMs: Int = 5000,
    var maxRetries: Int = 3,
    var lastTriggeredAt: OffsetDateTime? = null,
    var lastSuccessAt: OffsetDateTime? = null,
    var status: Int = 1,
    var createdBy: String? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedBy: String? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null
) {
    fun isActive(): Boolean = status == 1 && deletedAt == null
}

/**
 * Webhook 投递记录实体
 *
 * @author UIAM Team
 */
data class WebhookDeliveryEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var webhookId: Long? = null,
    var event: String? = null,
    var eventId: String? = null,
    var payload: String? = null,
    var attempt: Int = 1,
    /** success/failed/pending */
    var status: String = "pending",
    var httpStatus: Int? = null,
    var responseBody: String? = null,
    var errorMessage: String? = null,
    var durationMs: Int? = null,
    var nextRetryAt: OffsetDateTime? = null,
    var createdAt: OffsetDateTime? = null
)
