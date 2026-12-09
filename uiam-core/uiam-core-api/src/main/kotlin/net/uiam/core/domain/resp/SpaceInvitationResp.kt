package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

/**
 * 空间邀请响应 DTO
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
data class SpaceInvitationResp(
    /** 主键ID */
    val id: String?,
    /** 内部主键ID */
    @field:JsonIgnore
    val internalId: Long? = null,
    /** 所属空间ID */
    val spaceId: String,
    /** 所属租户ID */
    val tenantId: String,
    /** 所属空间内部ID */
    @field:JsonIgnore
    val internalSpaceId: Long? = null,
    /** 所属租户内部ID */
    @field:JsonIgnore
    val internalTenantId: Long? = null,
    /** 邀请码 */
    val code: String,
    /** 成员类型：staff / admin / external */
    val memberType: String = "staff",
    /** 邀请邮箱（可选，指定邮箱才能使用） */
    val email: String? = null,
    /** 最大使用次数（0 表示不限） */
    val maxUses: Int = 1,
    /** 已使用次数 */
    val usedCount: Int = 0,
    /** 状态：1=有效, 0=已禁用 */
    val status: Int = 1,
    /** 过期时间 */
    val expiresAt: OffsetDateTime? = null,
    /** 创建人ID */
    val createdBy: String? = null,
    /** 创建人内部ID */
    @field:JsonIgnore
    val internalCreatedBy: Long? = null,
    /** 创建时间 */
    val createdAt: OffsetDateTime? = null,
    /** 更新时间 */
    val updatedAt: OffsetDateTime? = null
)
