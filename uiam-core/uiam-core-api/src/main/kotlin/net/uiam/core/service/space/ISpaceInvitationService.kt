package net.uiam.core.service.space

import net.uiam.core.domain.resp.SpaceInvitationResp
import java.time.OffsetDateTime

/**
 * 空间邀请服务接口
 *
 * 用于 EIAM 模式下的管理员邀请注册。
 * 返回 DTO 类型，不引用 Entity。
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
interface ISpaceInvitationService {

    /**
     * 创建空间邀请
     */
    fun createInvitation(
        spaceId: Long, tenantId: Long, memberType: String = "staff",
        email: String? = null, maxUses: Int = 1, expiresAt: OffsetDateTime? = null,
        createdBy: Long? = null
    ): SpaceInvitationResp

    /**
     * 根据邀请码获取邀请信息
     */
    fun getByCode(code: String): SpaceInvitationResp

    /**
     * 使用邀请码（递增已用次数）
     */
    fun useInvitation(code: String, email: String?): SpaceInvitationResp

    /**
     * 列出空间下所有邀请
     */
    fun listBySpaceId(spaceId: Long): List<SpaceInvitationResp>

    /**
     * 禁用邀请，返回禁用后的邀请（REST 标准：停用型 DELETE 返回 200 + 更新后对象）
     */
    fun disableInvitation(id: String): SpaceInvitationResp
}
