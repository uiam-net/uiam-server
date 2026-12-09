package net.uiam.dept.domain.entity

import java.time.OffsetDateTime

/**
 * 组织-成员关系实体
 *
 * 表示 Membership 与 Organization 之间的多对多关系。
 * 一个 Membership 可以属于多个组织节点（通过 isPrimary 标记主部门）。
 *
 * @author UIAM Team
 * @since 2026-04-22
 */
data class OrgMembershipRelationEntity(
    /**
     * 主键ID
     */
    var id: Long? = null,

    /**
     * 全局唯一标识
     */
    var uuid: String? = null,

    /**
     * 组织节点ID
     */
    var orgId: Long? = null,

    /**
     * 成员关系ID (identity_memberships.id)
     */
    var membershipId: Long? = null,

    /**
     * 租户ID
     */
    var tenantId: Long? = null,

    /**
     * 空间ID
     */
    var spaceId: Long? = null,

    /**
     * 是否主部门
     */
    var isPrimary: Boolean = false,

    /**
     * 在该组织的职位名称
     */
    var positionTitle: String? = null,

    /**
     * 排序序号
     */
    var sortOrder: Int = 0,

    /**
     * 加入时间
     */
    var joinedAt: OffsetDateTime? = null,

    /**
     * 创建时间
     */
    var createdAt: OffsetDateTime? = null,

    /**
     * 更新时间
     */
    var updatedAt: OffsetDateTime? = null
)
