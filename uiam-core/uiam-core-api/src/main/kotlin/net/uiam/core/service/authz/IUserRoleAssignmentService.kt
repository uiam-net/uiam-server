package net.uiam.core.service.authz

/**
 * 用户角色分配服务
 *
 * 提供用户角色的分配和移除能力。
 * 由 uiam-authz-biz 提供具体实现，解耦 core 对 authz 的直接依赖。
 *
 * @author UIAM Team
 */
interface IUserRoleAssignmentService {

    /**
     * 为用户分配角色
     *
     * @param userId 用户ID
     * @param roleId 角色ID
     * @param createdBy 操作者ID
     * @param spaceId 空间ID
     */
    fun assignRoleToUser(userId: Long, roleId: Long, createdBy: Long, spaceId: Long)

    /**
     * 使用对外 UUID 为用户分配角色
     *
     * @param userId 用户内部ID
     * @param roleUuid 角色对外UUID
     * @param createdBy 操作者ID
     * @param spaceId 空间ID
     */
    fun assignRoleToUserByUuid(userId: Long, roleUuid: String, createdBy: Long, spaceId: Long)
}
