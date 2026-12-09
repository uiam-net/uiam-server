package net.uiam.core.service.authz

import net.uiam.core.domain.resp.RoleBriefResp

/**
 * 用户角色查询服务
 *
 * 查询用户的角色信息。
 * 由 uiam-authz-biz 提供具体实现，解耦 core 对 authz 的直接依赖。
 *
 * @author UIAM Team
 */
interface IUserRoleQueryService {

    /**
     * 获取用户的角色列表
     *
     * @param userId 用户ID
     * @return 角色简要信息列表
     */
    fun getUserRoles(userId: Long): List<RoleBriefResp>
}
