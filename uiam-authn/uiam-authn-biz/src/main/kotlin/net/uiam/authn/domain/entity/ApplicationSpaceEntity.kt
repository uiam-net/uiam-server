package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * 应用-空间关联实体
 *
 * 定义应用可以访问哪些空间，以及在该空间中的权限
 *
 * @author UIAM Team
 */
data class ApplicationSpaceEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 应用ID */
    var applicationId: Long? = null,

    /** 空间ID */
    var spaceId: Long? = null,

    /** 权限列表（JSON数组，如：["read", "write", "admin"]） */
    var permissions: String? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 创建人ID */
    var createdBy: Long? = null,

    /** 授权过期时间（null表示永不过期） */
    var expiresAt: OffsetDateTime? = null
)
