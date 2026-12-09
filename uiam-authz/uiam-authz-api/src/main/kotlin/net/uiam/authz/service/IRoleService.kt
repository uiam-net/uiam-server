package net.uiam.authz.service

import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.authz.domain.req.CreateRoleReq
import net.uiam.authz.domain.req.UpdateRoleReq
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.domain.resp.RoleStatistics

/**
 * 角色服务接口
 *
 * @author UIAM Team
 * @since 1.0.0
 */
interface IRoleService {

    /**
     * 创建角色
     *
     * @param request 创建请求
     * @return 创建后的角色
     */
    fun create(request: CreateRoleReq): RoleResp

    /**
     * 更新角色
     *
     * @param request 更新请求
     * @return 更新后的角色
     */
    fun update(request: UpdateRoleReq): RoleResp

    /**
     * 更新角色状态（1=启用, 0=禁用）
     *
     * 定点状态写入口：不改 name/code/description（与 [update] 的全量语义区分）。
     * 源端托管只读锁、系统特殊角色/内置角色保护与 [update] 同口径；
     * 状态未变时幂等 no-op（不写库、不失效权限缓存）。
     *
     * @param id 角色ID
     * @param status 目标状态（1=启用, 0=禁用）
     * @return 更新后的角色
     */
    fun updateStatus(id: Long, status: Int): RoleResp

    /**
     * 删除角色（检查是否有关联）
     *
     * @param id 角色ID
     * @return 是否删除成功
     */
    fun delete(id: Long): Boolean

    /**
     * 根据ID查询角色
     *
     * @param id 角色ID
     * @return 角色信息，不存在返回 null
     */
    fun getById(id: Long): RoleResp?

    /**
     * 根据 UUID 查询角色
     *
     * @param uuid 角色 UUID
     * @return 角色信息，不存在返回 null
     */
    fun getByUuid(uuid: String): RoleResp?

    /**
     * 根据代码查询角色
     *
     * @param tenantId 租户ID
     * @param code 角色代码
     * @return 角色信息，不存在返回 null
     */
    fun getByCode(tenantId: Long, code: String): RoleResp?

    /**
     * 分页查询角色
     *
     * @param current 当前页
     * @param size 每页大小
     * @param tenantId 租户ID（可选）
     * @param spaceId 空间ID（可选）
     * @param name 角色名称（可选，模糊查询）
     * @return 分页结果
     */
    fun page(current: Long, size: Long, tenantId: Long?, spaceId: Long?, name: String?): PageResult<RoleResp>

    /**
     * 角色列表（统一查询标准入口，/admv1/roles）
     *
     * filter 为 AND-only RSQL（RoleRsqlFilterAdapter 白名单编译），q 为关键词
     * contains，sort 为 `a,-b` 白名单排序；租户基线（tenant_id = 当前租户 OR 0）
     * 与会话可见性门禁由服务/仓储层强制追加。
     *
     * @param tenantId 租户ID（必填）
     * @param spaceId 空间ID（仅用于日志，不参与查询）
     */
    fun pageByFilter(
        tenantId: Long,
        spaceId: Long?,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<RoleResp>

    /**
     * 查询角色列表
     *
     * @param tenantId 租户ID（可选）
     * @return 角色列表
     */
    fun list(tenantId: Long?): List<RoleResp>

    /**
     * 给用户分配角色
     *
     * @param userId 用户ID
     * @param roleId 角色ID
     * @param createdBy 操作人ID
     * @return 是否分配成功
     */
    fun assignToUser(userId: Long, roleId: Long, createdBy: Long, spaceId: Long? = null): Boolean

    /**
     * 给用户/Agent 成员分配限时角色（JIT 提权，expiresAt 为 null 时等价永久分配）
     */
    fun assignToUserWithExpiry(
        userId: Long,
        roleId: Long,
        createdBy: Long,
        spaceId: Long? = null,
        expiresAt: java.time.OffsetDateTime? = null
    ): Boolean = assignToUser(userId, roleId, createdBy, spaceId)

    /**
     * 回收已到期的 JIT 临时角色绑定并驱逐缓存，返回回收条数
     */
    fun revokeExpiredSubjectRoles(): Int = 0

    /**
     * 移除用户角色
     *
     * @param userId 用户ID
     * @param roleId 角色ID
     * @param spaceId 空间ID（可选，用于空间级别权限隔离）
     * @return 是否移除成功
     */
    fun removeFromUser(userId: Long, roleId: Long, spaceId: Long? = null): Boolean

    /**
     * 批量给用户分配角色
     *
     * @param userIds 用户ID列表
     * @param roleId 角色ID
     * @param createdBy 操作人ID
     * @param spaceId 空间ID（可选，用于空间级别权限隔离）
     * @return 分配成功的用户数量
     */
    fun batchAssignToUsers(userIds: List<String>, roleId: Long, createdBy: Long, spaceId: Long? = null): Int

    /**
     * 替换用户的所有角色（删除旧角色，分配新角色）
     *
     * @param userId 用户ID
     * @param roleIds 新的角色ID列表
     * @param createdBy 操作人ID
     * @param spaceId 空间ID（可选，用于空间级别权限隔离）
     */
    fun replaceUserRoles(userId: Long, roleIds: List<String>, createdBy: Long, spaceId: Long? = null)

    // ========== P1: 机器主体角色分配 ==========

    /**
     * 给机器主体（服务账号）分配角色（P1）。
     *
     * 与 [assignToUser] 对称，区别仅在于写入的 `subject_type = MACHINE`，
     * 用于在 `authz_subject_roles` 中区分"这个角色绑定是给机器的"。
     *
     * @param machineId 服务账号的 membership id（与 USER 的 userId 同语义，
     *                  均为 `identity_memberships.id`；服务账号在 M2M 应用创建时自动建）
     * @param roleId 角色 ID
     * @param createdBy 操作人 membership id
     * @param spaceId 空间 ID（可选，null = 租户级）
     * @return 是否分配成功（已拥有该角色时返回 false）
     */
    fun assignToMachine(machineId: Long, roleId: Long, createdBy: Long, spaceId: Long? = null): Boolean

    /** 给机器主体（服务账号/数字员工）分配带到期时间的 JIT 临时角色（ADR-4）。 */
    fun assignToMachineWithExpiry(
        machineId: Long,
        roleId: Long,
        createdBy: Long,
        spaceId: Long? = null,
        expiresAt: java.time.OffsetDateTime? = null
    ): Boolean = assignToMachine(machineId, roleId, createdBy, spaceId)

    /**
     * 移除机器主体的角色（P1）。
     *
     * 与 [removeFromUser] 对称，仅删除 `subject_type = MACHINE` 的绑定。
     */
    fun removeFromMachine(machineId: Long, roleId: Long, spaceId: Long? = null): Boolean

    /**
     * 批量给机器主体分配角色（P1）。
     *
     * 与 [batchAssignToUsers] 对称。
     *
     * @param machineIds 服务账号 membership id 列表（字符串形式，兼容现有 API 风格）
     * @return 分配成功的数量
     */
    fun batchAssignToMachines(machineIds: List<String>, roleId: Long, createdBy: Long, spaceId: Long? = null): Int

    /**
     * 替换机器主体（服务账号）的全部直接角色（应用视角角色管理）。
     *
     * 与 [replaceUserRoles] 对称，供 `PUT /admv1/applications/{id}/roles` 使用：
     * 先清空该服务账号的直接角色绑定（兼容迁移期经用户端点写入的 USER 类型行），
     * 再按新集合逐一以 `subject_type = MACHINE` 写入。
     *
     * @param machineId 服务账号 membership id
     * @param roleIds 角色 uuid 列表
     * @param createdBy 操作人 membership id
     * @param spaceId 空间 ID（可选，null = 租户级）
     */
    fun replaceMachineRoles(machineId: Long, roleIds: List<String>, createdBy: Long, spaceId: Long? = null)

    /**
     * 给组织分配角色
     *
     * @param orgId 组织ID
     * @param roleId 角色ID
     * @param createdBy 操作人ID
     * @return 是否分配成功
     */
    fun assignToOrganization(orgId: Long, roleId: Long, createdBy: Long): Boolean

    /**
     * 获取用户的所有有效角色
     *
     * @param userId 用户ID
     * @return 用户角色列表
     */
    fun getRolesByUser(userId: Long): List<RoleResp>

    /**
     * 获取角色下的用户列表
     *
     * @param roleId 角色ID
     * @return 用户ID列表
     */
    fun getUsersByRole(roleId: Long): List<String>

    /**
     * 检查用户是否拥有角色
     *
     * @param userId 用户ID
     * @param roleId 角色ID
     * @return 是否拥有该角色
     */
    fun hasRole(userId: Long, roleId: Long): Boolean

    /**
     * 检查用户是否拥有任意角色
     *
     * @param userId 用户ID
     * @param roleIds 角色ID列表
     * @return 是否拥有任意角色
     */
    fun hasAnyRole(userId: Long, roleIds: List<String>): Boolean

    /**
     * 获取角色统计
     *
     * @param tenantId 租户ID
     * @param spaceId 空间ID（可选）
     * @return 角色统计信息
     */
    fun getStatistics(tenantId: Long, spaceId: Long?): RoleStatistics

    // ========== 权限分配方法 ==========

    /**
     * 为角色分配权限
     *
     * @param roleId 角色ID
     * @param permissionIds 权限ID列表
     * @param createdBy 创建人ID
     */
    fun assignPermissions(roleId: Long, permissionIds: List<String>, createdBy: Long?)

    /**
     * 移除角色权限
     *
     * @param roleId 角色ID
     * @param permissionIds 权限ID列表
     */
    fun removePermissions(roleId: Long, permissionIds: List<String>)

    /**
     * 为角色批量添加用户
     *
     * @param roleId 角色ID
     * @param userIds 用户ID列表（字符串形式）
     * @return 成功添加的数量
     */
    fun addUsersToRole(roleId: Long, userIds: List<String>): Int

    /**
     * 查询角色的权限列表
     *
     * @param roleId 角色ID
     * @return 权限ID列表
     */
    fun getPermissionsByRole(roleId: Long): List<String>

    /**
     * 清空角色权限
     *
     * @param roleId 角色ID
     */
    fun clearPermissions(roleId: Long)

    /**
     * 获取角色的用户列表（包含完整用户信息，统一查询标准入口）
     *
     * 改为 membership 表 + EXISTS(authz_subject_roles) DB 侧分页；
     * filter/sort 白名单复用 MembershipRsqlFilterAdapter；roleId 是路径参数基线，
     * 不是 filter selector。
     *
     * @param roleId 角色内部 ID（路径参数）
     * @param filter AND-only RSQL（MembershipRsqlFilterAdapter 白名单编译）
     * @param q 关键词 contains（username/display_name/email/phone）
     * @param sort `a,-b` 白名单排序
     */
    fun getRoleUsersByFilter(
        roleId: Long,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<net.uiam.core.domain.resp.UserResp>

}
