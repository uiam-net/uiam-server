package net.uiam.authz.service.bridge

import org.springframework.stereotype.Service
import net.uiam.authz.service.IRoleService
import net.uiam.core.domain.resp.RoleBriefResp
import net.uiam.core.service.authz.IUserRoleQueryService

/**
 * 用户角色查询服务实现
 *
 * 桥接 core-api 定义的 IUserRoleQueryService 接口，
 * 使用 authz 模块的 IRoleService 查询用户角色。
 *
 * @author UIAM Team
 */
@Service
class UserRoleQueryServiceImpl(
    private val roleService: IRoleService
) : IUserRoleQueryService {

    override fun getUserRoles(userId: Long): List<RoleBriefResp> {
        return roleService.getRolesByUser(userId).map {
            RoleBriefResp(
                id = it.id,
                internalId = it.internalId,
                code = it.code,
                name = it.name
            )
        }
    }
}
