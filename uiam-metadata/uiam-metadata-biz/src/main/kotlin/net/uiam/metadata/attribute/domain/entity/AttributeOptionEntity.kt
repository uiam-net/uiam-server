package net.uiam.metadata.attribute.domain.entity

import java.time.OffsetDateTime

/**
 * 扩展属性选项实体（下拉/多选字段的预定义选项）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class AttributeOptionEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long? = null,
    var fieldId: Long? = null,
    var optionLabel: String? = null,
    var optionValue: String? = null,
    var optionColor: String? = null,
    var sortOrder: Int = 0,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var deletedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null,
)
