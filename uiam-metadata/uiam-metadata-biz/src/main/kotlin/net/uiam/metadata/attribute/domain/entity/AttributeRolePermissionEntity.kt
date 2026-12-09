package net.uiam.metadata.attribute.domain.entity

import java.time.OffsetDateTime

/**
 * 扩展属性角色权限实体（按角色控制字段的可见性与可编辑性）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class AttributeRolePermissionEntity(
    var id: Long? = null,
    var tenantId: Long? = null,
    var spaceId: Long? = null,
    var fieldId: Long? = null,
    var roleId: Long? = null,
    var visible: Boolean = true,
    var editable: Boolean = true,
    var createdBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
)
