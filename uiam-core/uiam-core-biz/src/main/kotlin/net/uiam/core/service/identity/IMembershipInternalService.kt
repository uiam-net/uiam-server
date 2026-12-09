package net.uiam.core.service.identity

import net.uiam.core.domain.entity.MembershipEntity
import java.time.OffsetDateTime

/**
 * 租户成员关系内部 Service 接口
 *
 * 包含返回 MembershipEntity 的方法，仅在 biz 层及依赖 biz 的模块中使用。
 * api 层接口 IMembershipBaseService 不引用 Entity 类型。
 *
 * @author UIAM Team
 * @since 2026-04-03
 */
interface IMembershipInternalService {

    /**
     * 创建成员（会关联或创建同租户 Identity）
     *
     * @param tenantId 租户ID
     * @param spaceId 空间ID
     * @param username 用户名
     * @param email 邮箱（可选）
     * @param phone 手机号（可选）
     * @param displayName 显示名称（可选）
     * @param memberType 成员类型，默认为 STANDARD
     * @param externalId 外部 IdP 用户标识（可选）
     * @return 创建后的成员实体
     */
    fun createWithProfile(
        tenantId: Long,
        spaceId: Long,
        username: String,
        email: String? = null,
        phone: String? = null,
        displayName: String? = null,
        memberType: String = MembershipEntity.MEMBER_TYPE_STANDARD,
        externalId: String? = null
    ): MembershipEntity

    /**
     * 在指定 identity 下创建成员关系（不新建 identity）
     *
     * ciam 多企业客户模型：
     * 同一 identity 在各企业租户各有一条 membership；社交登录 JIT 复用既有 identity 时
     * 走本方法，区别于 createWithProfile 的 getOrCreate 语义。
     *
     * @param tenantId 租户ID
     * @param spaceId 空间ID
     * @param username 用户名
     * @param identityId 复用的身份ID
     * @param memberType 成员类型，默认为 STANDARD
     * @param externalId 外部 IdP 用户标识（可选）
     * @return 创建后的成员实体
     */
    fun createWithIdentity(
        tenantId: Long,
        spaceId: Long,
        username: String,
        identityId: Long,
        memberType: String = MembershipEntity.MEMBER_TYPE_STANDARD,
        externalId: String? = null
    ): MembershipEntity

    /**
     * 通过邮箱在租户内查找成员
     *
     * @param tenantId 租户ID
     * @param email 邮箱地址
     * @return 成员实体，如果不存在则返回 null
     */
    fun getByTenantAndEmail(tenantId: Long, email: String): MembershipEntity?

    /**
     * 通过手机号在租户内查找成员
     *
     * @param tenantId 租户ID
     * @param phone 手机号
     * @return 成员实体，如果不存在则返回 null
     */
    fun getByTenantAndPhone(tenantId: Long, phone: String): MembershipEntity?

    /**
     * 通过外部标识（外部系统主键，如业务应用 staffId）在租户内反查成员
     *
     * external_id 在租户内唯一（uk_membership_tenant_external_id），
     * 是外部系统 ↔ uiam 的运行期对照键。
     *
     * @param tenantId 租户ID
     * @param externalId 外部标识
     * @return 成员实体，如果不存在则返回 null
     */
    fun getByExternalId(tenantId: Long, externalId: String): MembershipEntity?

    /**
     * 通过标识符（用户名/邮箱/手机号）在租户内查找成员
     *
     * @param tenantId 租户ID
     * @param identifier 标识符（用户名、邮箱或手机号）
     * @return 成员实体，如果不存在则返回 null
     */
    fun getByIdentifierInTenant(tenantId: Long, identifier: String): MembershipEntity?

    /**
     * 通过标识符（用户名/邮箱/手机号）在指定空间内查找成员
     *
     * @param tenantId 租户ID
     * @param spaceId 空间ID
     * @param identifier 标识符（用户名、邮箱或手机号）
     * @return 成员实体，如果不存在则返回 null
     */
    fun getByIdentifierInSpace(tenantId: Long, spaceId: Long, identifier: String): MembershipEntity?

    /**
     * 创建岗位账号（POSITION 类型 Membership）
     */
    fun createPositionAccount(
        tenantId: Long,
        spaceId: Long,
        username: String,
        positionName: String,
        positionCode: String?,
        displayName: String?,
        identityId: Long
    ): MembershipEntity

    /**
     * 转移岗位账号持有人
     */
    fun transferPositionAccount(
        membershipId: Long,
        toIdentityId: Long,
        transferReason: String?,
        operatedBy: Long?
    )

    /**
     * 创建外包人员账号（EXTERNAL 类型 Membership）
     */
    fun createExternalMember(
        tenantId: Long,
        spaceId: Long,
        username: String,
        email: String?,
        phone: String?,
        displayName: String?,
        contractStart: OffsetDateTime?,
        contractEnd: OffsetDateTime?
    ): MembershipEntity

    /**
     * 批量禁用合同已到期的外包人员
     */
    fun disableExpiredExternalMembers(): List<Long>

}
