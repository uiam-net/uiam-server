package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 应用分组实体
 *
 * @author UIAM Team
 */
data class AppGroupEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var name: String? = null,
    var code: String? = null,
    var description: String? = null,
    var status: Int = 1,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var deletedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null,
)
