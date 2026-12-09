package net.uiam.authz.domain.entity

import net.uiam.authz.domain.enums.RoleSourceEnum
import net.uiam.authz.domain.enums.SubjectTypeEnum
import java.time.OffsetDateTime

/**
 * 主体-角色关联实体
 *
 * 统一的用户角色和组织角色关联表
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class SubjectRoleEntity(

    /** 主键ID */
    var id: Long? = null,

    /** 关联UUID */
    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 主体类型（USER-用户, ORGANIZATION-组织） */
    var subjectType: SubjectTypeEnum? = null,

    /** 主体ID（user_id 或 organization_id） */
    var subjectId: Long? = null,

    /** 角色ID */
    var roleId: Long? = null,

    /** 来源类型（DIRECT-直接分配, ORGANIZATION-组织继承） */
    var sourceType: RoleSourceEnum? = null,

    /** 来源组织ID（当source_type=ORGANIZATION时） */
    var sourceOrgId: Long? = null,

    /** 用户ID（当subject_type=USER时，用于快速查询） */
    var userId: Long? = null,

    /** 空间ID（用于空间级别权限隔离，NULL表示租户全局角色） */
    var spaceId: Long? = null,

    /** 角色过期时间（NULL表示永久有效） */
    var expiresAt: OffsetDateTime? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null,

    /** 创建人ID */
    var createdBy: Long? = null
)
