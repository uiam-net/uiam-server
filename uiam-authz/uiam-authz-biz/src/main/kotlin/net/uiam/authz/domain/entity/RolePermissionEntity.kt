package net.uiam.authz.domain.entity

import java.time.OffsetDateTime

/**
 * 角色-权限关联实体
 *
 * @author UIAM Team
 */
data class RolePermissionEntity(

    /** 主键ID */
    var id: Long? = null,

    /** 关联UUID */
    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 角色ID */
    var roleId: Long? = null,

    /** 权限ID */
    var permissionId: Long? = null,

    /** 创建人ID */
    var createdBy: Long? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null
)
