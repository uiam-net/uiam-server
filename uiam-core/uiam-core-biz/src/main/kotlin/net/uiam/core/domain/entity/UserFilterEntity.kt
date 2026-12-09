package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 用户筛选器实体（用户保存的目录筛选条件，按所有者隔离）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class UserFilterEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long? = null,
    var ownerUserId: Long? = null,
    var name: String? = null,
    var filterJson: String? = null,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var deletedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null,
)
