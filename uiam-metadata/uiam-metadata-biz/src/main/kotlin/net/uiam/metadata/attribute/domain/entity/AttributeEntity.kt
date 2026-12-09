package net.uiam.metadata.attribute.domain.entity

import net.uiam.metadata.attribute.domain.enums.AttributeCategoryEnum
import java.time.OffsetDateTime

/**
 * 扩展属性实体（租户/空间隔离的用户扩展属性与标签字段定义）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class AttributeEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long? = null,
    var fieldKey: String? = null,
    var displayName: String? = null,
    var category: String? = null,          // AttributeCategoryEnum.code
    var valueType: String? = null,         // AttributeValueTypeEnum.code
    var required: Boolean = false,
    var filterable: Boolean = false,
    var listVisible: Boolean = false,
    var source: String? = null,            // AttributeSourceEnum.code
    var objectType: String = "USER",
    var sortOrder: Int = 0,
    var metadataJson: String? = null,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var deletedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null,
) {
    val isLabel: Boolean get() = category == AttributeCategoryEnum.LABEL.code
    fun storageToken(): String = "f_${id ?: error("field id 未生成")}"
}
