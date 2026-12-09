package net.uiam.authz.service.bridge

import org.springframework.stereotype.Service
import net.uiam.authz.service.IRoleService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.authz.IUserRoleAssignmentService

/**
 * 用户角色分配服务实现
 *
 * 桥接 core-api 定义的 IUserRoleAssignmentService 接口，
 * 使用 authz 模块的 IRoleService 执行角色分配。
 *
 * @author UIAM Team
 */
@Service
class UserRoleAssignmentServiceImpl(
    private val roleService: IRoleService
) : IUserRoleAssignmentService {

    override fun assignRoleToUser(userId: Long, roleId: Long, createdBy: Long, spaceId: Long) {
        roleService.assignToUser(
            userId = userId,
            roleId = roleId,
            createdBy = createdBy,
            spaceId = spaceId
        )
    }

    override fun assignRoleToUserByUuid(userId: Long, roleUuid: String, createdBy: Long, spaceId: Long) {
        val roleId = roleService.getByUuid(roleUuid)?.internalId
            ?: throwError(ErrorCodeEnum.ROLE_NOT_FOUND, "角色不存在: $roleUuid")

        roleService.assignToUser(
            userId = userId,
            roleId = roleId,
            createdBy = createdBy,
            spaceId = spaceId
        )
    }
}
