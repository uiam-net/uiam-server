package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 自然人身份实体
 *
 * 表示某个租户内的身份主体。
 * tenant_id 记录真实所属租户。
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
data class IdentityEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 所属租户 ID */
    var tenantId: Long? = null,

    /** 真实姓名 */
    var name: String? = null,

    /** 显示名/昵称 */
    var displayName: String? = null,

    /** 主邮箱 */
    var primaryEmail: String? = null,

    /** 主手机号 */
    var primaryPhone: String? = null,

    /** 头像 URL */
    var avatarUrl: String? = null,

    /** 状态：1=正常, 0=禁用 */
    var status: Int? = STATUS_ACTIVE,

    /** 来源：MANUAL/SCIM/LDAP/REGISTRATION */
    var source: String? = SOURCE_MANUAL,

    /** 外部 IdP 用户标识 */
    var externalId: String? = null,

    /** 扩展信息 JSON */
    var metadata: String? = null,

    /** 创建人ID */
    var createdBy: Long? = null,

    /** 更新人ID */
    var updatedBy: Long? = null,

    /** 删除人ID */
    var deletedBy: Long? = null,

    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null
) {
    companion object {
        const val STATUS_ACTIVE = 1
        const val STATUS_DISABLED = 0

        const val SOURCE_MANUAL = "MANUAL"
        const val SOURCE_SCIM = "SCIM"
        const val SOURCE_LDAP = "LDAP"
        const val SOURCE_REGISTRATION = "REGISTRATION"
    }

    fun isActive(): Boolean = status == STATUS_ACTIVE && deletedAt == null
    fun isDeleted(): Boolean = deletedAt != null
    fun isDisabled(): Boolean = status == STATUS_DISABLED
}
