package net.uiam.core.service.identity

import net.uiam.core.domain.req.IdentityCreateReq
import net.uiam.core.domain.resp.IdentityResp
import net.uiam.core.domain.resp.MembershipResp

/**
 * 身份 Service 接口（API 层）
 *
 * 返回 DTO 类型，不引用 Entity。
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
interface IIdentityBaseService {

    /**
     * 根据 ID 获取 Identity
     */
    fun getById(id: Long): IdentityResp?

    /**
     * 根据 UUID 获取 Identity
     */
    fun getByUuid(uuid: String): IdentityResp?

    /**
     * 创建 Identity
     */
    fun create(request: IdentityCreateReq): IdentityResp

    /**
     * 更新 Identity 基本信息
     */
    fun update(id: Long, name: String?, displayName: String?, primaryEmail: String?, primaryPhone: String?): IdentityResp

    /**
     * 根据 UUID 更新 Identity 基本信息
     */
    fun updateByUuid(uuid: String, name: String?, displayName: String?, primaryEmail: String?, primaryPhone: String?): IdentityResp

    /**
     * 禁用 Identity（级联禁用所有 STANDARD/ADMIN/EXTERNAL Membership）
     */
    fun disable(id: Long)

    /**
     * 根据 UUID 禁用 Identity
     */
    fun disableByUuid(uuid: String)

    /**
     * 获取该自然人关联的所有 Memberships
     */
    fun listMemberships(identityId: Long): List<MembershipResp>

    /**
     * 根据 UUID 获取该自然人关联的所有 Memberships
     */
    fun listMembershipsByUuid(uuid: String): List<MembershipResp>
}
