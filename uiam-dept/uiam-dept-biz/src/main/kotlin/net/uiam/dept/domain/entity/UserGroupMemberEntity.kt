package net.uiam.dept.domain.entity

import java.time.OffsetDateTime

/**
 * 用户组成员关联实体
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
data class UserGroupMemberEntity(
    var id: Long? = null,

    var uuid: String? = null,

    var tenantId: Long? = null,

    var userGroupId: Long? = null,

    var userId: Long? = null,

    /** 是否为组长 */
    var isLeader: Boolean = false,

    /** 加入时间 */
    var joinedAt: OffsetDateTime? = null,

    /** 创建人ID */
    var createdBy: Long? = null,

    var createdAt: OffsetDateTime? = null
)
