package net.uiam.core.service.identity

import net.uiam.core.domain.resp.MembershipResp

/**
 * 租户成员关系 Service 接口
 *
 * 仅包含返回 DTO（MembershipResp）的方法，不引用 Entity 类型。
 * Entity 返回类型的方法见 IMembershipInternalService（biz 模块）。
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
interface IMembershipBaseService {

    /**
     * 根据ID查询成员关系
     *
     * @param id 成员关系ID
     * @return 成员关系响应，如果不存在则返回 null
     */
    fun getById(id: Long): MembershipResp?

    /**
     * 根据 UUID 查询成员关系
     *
     * @param uuid 成员关系 UUID
     * @return 成员关系响应，如果不存在则返回 null
     */
    fun getByUuid(uuid: String): MembershipResp?

    /**
     * 根据租户ID和用户名查询成员关系
     *
     * @param tenantId 租户ID
     * @param username 用户名
     * @return 成员关系响应，如果不存在则返回 null
     */
    fun getByTenantAndUsername(tenantId: Long, username: String): MembershipResp?

    /**
     * 根据用户名查询成员关系（全局查询）
     *
     * @param username 用户名
     * @return 成员关系响应，如果不存在则返回 null
     */
    fun getByUsername(username: String): MembershipResp?

    /**
     * 根据租户ID查询所有成员关系
     *
     * @param tenantId 租户ID
     * @return 成员关系列表
     */
    fun listByTenantId(tenantId: Long): List<MembershipResp>

    /**
     * 更新成员关系
     *
     * @param id 成员关系ID
     * @param memberType 成员类型（可选）
     * @param status 状态（可选）
     * @return 更新后的成员关系响应
     */
    fun update(id: Long, memberType: String? = null, status: Int? = null): MembershipResp

    /**
     * 根据 UUID 更新成员关系
     *
     * @param uuid 成员关系 UUID
     * @param memberType 成员类型（可选）
     * @param status 状态（可选）
     * @return 更新后的成员关系响应
     */
    fun updateByUuid(uuid: String, memberType: String? = null, status: Int? = null): MembershipResp

    /**
     * 删除成员关系（软删除）
     *
     * @param id 成员关系ID
     */
    fun delete(id: Long)

    /**
     * 设置成员关系为主要关系
     *
     * @param membershipId 成员关系ID
     */
    fun setAsPrimary(membershipId: String)
}
