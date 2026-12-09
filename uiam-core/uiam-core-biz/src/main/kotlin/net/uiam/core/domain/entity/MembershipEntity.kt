package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 租户成员关系实体
 *
 * 身份与租户的多对多关系，一个身份可以在多个租户中拥有成员关系
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
data class MembershipEntity(
    /**
     * 主键ID
     */
    var id: Long? = null,

    /**
     * 对外稳定标识
     */
    var uuid: String? = null,

    /**
     * 所属租户ID
     */
    var tenantId: Long? = null,

    /**
     * 所属空间ID（可选）
     */
    var spaceId: Long? = null,

    /**
     * 租户内唯一的用户名
     */
    var username: String? = null,

    /**
     * 邮箱（租户内唯一）
     */
    var email: String? = null,

    /**
     * 手机号（租户内唯一）
     */
    var phone: String? = null,

    /**
     * 显示名称
     */
    var displayName: String? = null,

    /**
     * 头像 URL
     */
    var avatarUrl: String? = null,

    /**
     * 成员类型：STANDARD=标准成员, ADMIN=管理员, EXTERNAL=外部用户
     */
    var memberType: String? = "STANDARD",

    /**
     * 状态：1=正常, 0=已禁用, 2=已邀请, 3=已拒绝
     */
    var status: Int? = 1,

    /**
     * 是否为该租户下的主要成员关系（用于多租户场景）
     */
    var isPrimary: Boolean? = false,

    /**
     * 外部 IdP 的用户标识（用于 SSO/LDAP 映射）
     */
    var externalId: String? = null,

    /**
     * 关联的 Application ID（仅 SERVICE_ACCOUNT 类型有值）
     */
    var applicationId: Long? = null,

    /**
     * 关联的全局自然人ID（FK → identity_identities.id）
     */
    var identityId: Long? = null,

    /**
     * 合同开始时间（EXTERNAL 专用）
     */
    var contractStart: OffsetDateTime? = null,

    /**
     * 合同结束时间（EXTERNAL 专用）
     */
    var contractEnd: OffsetDateTime? = null,

    /**
     * 岗位名称（POSITION 专用）
     */
    var positionName: String? = null,

    /**
     * 岗位代码（POSITION 专用）
     */
    var positionCode: String? = null,

    /**
     * 删除时间
     */
    var deletedAt: OffsetDateTime? = null,

    /**
     * 创建时间
     */
    var createdAt: OffsetDateTime? = null,

    /**
     * 更新时间
     */
    var updatedAt: OffsetDateTime? = null
) {
    companion object {
        /** 成员类型常量 */
        const val MEMBER_TYPE_STANDARD = "STANDARD"
        const val MEMBER_TYPE_ADMIN = "ADMIN"
        const val MEMBER_TYPE_EXTERNAL = "EXTERNAL"
        const val MEMBER_TYPE_SERVICE_ACCOUNT = "SERVICE_ACCOUNT"
        const val MEMBER_TYPE_AGENT = "AGENT"
        const val MEMBER_TYPE_POSITION = "POSITION"

        /** 机器/数字员工主体类型集合（SA + AGENT） */
        val MACHINE_MEMBER_TYPES = setOf(MEMBER_TYPE_SERVICE_ACCOUNT, MEMBER_TYPE_AGENT)

        /** 状态常量 */
        const val STATUS_ACTIVE = 1
        const val STATUS_DISABLED = 0
        const val STATUS_INVITED = 2
        const val STATUS_DECLINED = 3
    }

    /**
     * 是否为正常状态
     */
    fun isActive(): Boolean = status == STATUS_ACTIVE && deletedAt == null

    /**
     * 是否已删除
     */
    fun isDeleted(): Boolean = deletedAt != null

    /**
     * 是否已禁用
     */
    fun isDisabled(): Boolean = status == STATUS_DISABLED

    /**
     * 是否为管理员
     */
    fun isAdmin(): Boolean = MEMBER_TYPE_ADMIN == memberType

    /**
     * 是否为标准成员
     */
    fun isStandard(): Boolean = MEMBER_TYPE_STANDARD == memberType

    /**
     * 是否为外部用户
     */
    fun isExternal(): Boolean = MEMBER_TYPE_EXTERNAL == memberType

    /**
     * 是否为服务账号
     */
    fun isServiceAccount(): Boolean = MEMBER_TYPE_SERVICE_ACCOUNT == memberType

    /**
     * 是否为数字员工（Agent）
     */
    fun isAgent(): Boolean = MEMBER_TYPE_AGENT == memberType

    /**
     * 是否为机器主体（服务账号或数字员工）
     */
    fun isMachineMember(): Boolean = memberType in MACHINE_MEMBER_TYPES

    /**
     * 是否为岗位账号
     */
    fun isPosition(): Boolean = MEMBER_TYPE_POSITION == memberType
}
