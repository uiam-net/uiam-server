package net.uiam.authn.service

import net.uiam.authn.domain.resp.CredentialResp

/**
 * 认证凭证 Service 接口
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
interface ICredentialBaseService {

    /**
     * 根据ID查询凭证
     */
    fun getById(id: Long): CredentialResp?

    /**
     * 更新凭证
     */
    fun update(id: Long, secretHash: String? = null): CredentialResp

    /**
     * 删除凭证（软删除）
     */
    fun delete(id: Long)

    /**
     * 验证密码
     */
    fun verifyPassword(
        identifier: String,
        password: String,
        credentialType: String = "PASSWORD",
        tenantId: Long? = null
    ): CredentialResp?

    /**
     * 更新密码凭证
     */
    fun updatePassword(credentialId: String, newPassword: String): CredentialResp

    /**
     * 撤销凭证
     */
    fun revoke(credentialId: String)

    /**
     * 标记凭证为已使用
     */
    fun markAsUsed(credentialId: String)

    // ================================ Membership-based 方法 ================================

    /**
     * 创建密码凭证（基于 membership_id）
     *
     * @param membershipId 成员关系ID
     * @param tenantId 租户ID
     * @param identifier 凭证标识（用户名）
     * @param password 明文密码（可选，为 null 时仅创建凭证记录）
     * @return 创建后的凭证响应
     */
    fun createPasswordCredentialForMembership(
        membershipId: Long,
        tenantId: Long,
        identifier: String,
        password: String?
    ): CredentialResp

    /**
     * 通过 membership_id 查找凭证
     */
    fun getByMembershipId(membershipId: Long, credentialType: String): CredentialResp?

    /**
     * 通过 membership_id 验证密码
     */
    fun verifyPasswordForMembership(membershipId: Long, rawPassword: String): Boolean

    /**
     * 跨 membership 批量验证密码（跨租户登录）：
     * 一次查询取全部候选凭证后按传入顺序逐个比对，返回全部命中的 membershipId
     * （多租户用户密码命中多个租户时进入选择态）；命中项顺带完成 markAsUsed
     * 与低成本 hash 的透明升级。
     */
    fun verifyPasswordAcrossMemberships(membershipIds: List<Long>, rawPassword: String): List<Long>
}
