package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import java.time.OffsetDateTime

/**
 * 租户成员关系响应
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
data class MembershipResp(
    /** 主键ID */
    val id: String?,
    /** 内部主键ID */
    @field:JsonIgnore
    val internalId: Long? = null,
    /** 所属租户ID */
    val tenantId: String?,
    /** 内部租户ID */
    @field:JsonIgnore
    val internalTenantId: Long? = null,
    /** 所属空间ID */
    val spaceId: String?,
    /** 内部空间ID */
    @field:JsonIgnore
    val internalSpaceId: Long? = null,
    /** 租户内唯一的用户名 */
    val username: String?,
    /** 成员类型：STANDARD / ADMIN / EXTERNAL */
    val memberType: String?,
    /** 状态：1=正常, 0=已禁用, 2=已邀请, 3=已拒绝 */
    val status: Int?,
    /** 是否为该租户下的主要成员关系 */
    val isPrimary: Boolean?,
    /** 外部系统主键（接入方幂等键；资源方侧 = identity uuid，批量回配/对账锚） */
    val externalId: String? = null,
    /** 关联的全局自然人身份ID */
    val identityId: String? = null,
    /** 内部 Identity 主键 */
    @field:JsonIgnore
    val internalIdentityId: Long? = null,
    /** 岗位名称 */
    val positionName: String? = null,
    /** 岗位编码 */
    val positionCode: String? = null,
    /** 显示名/昵称（来自 membership；如空可由消费方回退到 identity.displayName） */
    val displayName: String? = null,
    /** 邮箱（来自 membership） */
    val email: String? = null,
    /** 手机号（来自 membership） */
    val phone: String? = null,
    /** 头像 URL（来自 membership） */
    val avatarUrl: String? = null,
    /** 合同开始时间 */
    val contractStart: OffsetDateTime? = null,
    /** 合同结束时间 */
    val contractEnd: OffsetDateTime? = null,
    /** 创建时间 */
    val createdAt: OffsetDateTime?,
    /** 更新时间 */
    val updatedAt: OffsetDateTime?
)
