package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 通知公告实体（站内信/系统公告）
 *
 * @author UIAM Team
 */
data class AnnouncementEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long = 0,
    var title: String? = null,
    var content: String? = null,
    var summary: String? = null,
    var category: String = "system",
    var level: String = "info",
    var targetType: String = "all",
    /** JSON 数组字符串 */
    var targetIds: String? = null,
    var senderId: Long? = null,
    var senderName: String? = null,
    var publishAt: OffsetDateTime? = null,
    var expireAt: OffsetDateTime? = null,
    var pinned: Int = 0,
    var readCount: Int = 0,
    var status: Int = 0,
    var createdBy: String? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedBy: String? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null
) {
    fun isPublished(): Boolean = status == 1 && deletedAt == null
}

/**
 * 公告阅读记录实体
 *
 * @author UIAM Team
 */
data class AnnouncementReadEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long = 0,
    var announcementId: Long? = null,
    var userId: Long? = null,
    var readAt: OffsetDateTime? = null,
    var acked: Int = 0
)
