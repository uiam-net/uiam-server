package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 敏感词实体（内容审核）
 *
 * @author UIAM Team
 */
data class SensitiveWordEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long = 0,
    var name: String? = null,
    var word: String? = null,
    /** politics/porn/abuse/ad/other */
    var category: String = "other",
    /** block/review/replace */
    var action: String = "block",
    var replacement: String? = null,
    var description: String? = null,
    var status: Int = 1,
    var createdBy: String? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedBy: String? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null
) {
    fun isActive(): Boolean = status == 1 && deletedAt == null
}
