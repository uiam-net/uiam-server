package net.uiam.core.service.identity

import net.uiam.core.domain.entity.IdentityEntity

/**
 * 自然人身份内部 Service 接口（Biz 层）
 *
 * 返回 Entity 类型，仅在 biz 模块内部使用。
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
interface IIdentityInternalService {

    /**
     * 根据 ID 获取 Identity Entity
     */
    fun getEntityById(id: Long): IdentityEntity?

    /**
     * 根据 UUID 获取 Identity Entity
     */
    fun getEntityByUuid(uuid: String): IdentityEntity?

    /**
     * 在租户内通过邮箱查找 Identity
     */
    fun getByEmail(tenantId: Long, email: String): IdentityEntity?

    /**
     * 在租户内通过手机号查找 Identity
     */
    fun getByPhone(tenantId: Long, phone: String): IdentityEntity?

    /**
     * 在租户内通过外部 ID 查找 Identity
     */
    fun getByExternalId(tenantId: Long, externalId: String): IdentityEntity?

    /**
     * 在租户内创建或复用 Identity（如果邮箱/手机号已存在则返回已有的）
     */
    fun getOrCreate(tenantId: Long, name: String?, email: String?, phone: String?, displayName: String?): IdentityEntity

    /**
     * 禁用 Identity 及其关联的个人类型 Memberships
     *
     * @param identityId 要禁用的 Identity ID
     * @param excludePosition 是否排除 POSITION 类型 Membership（默认 true）
     */
    fun disableWithMemberships(identityId: Long, excludePosition: Boolean = true)
}
