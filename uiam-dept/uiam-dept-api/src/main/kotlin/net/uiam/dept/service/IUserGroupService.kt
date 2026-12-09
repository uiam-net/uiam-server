package net.uiam.dept.service

import net.uiam.dept.domain.req.CreateUserGroupReq
import net.uiam.dept.domain.req.UpdateUserGroupReq
import net.uiam.dept.domain.resp.GroupRoleItemResp
import net.uiam.dept.domain.resp.UserGroupResp
import net.uiam.dept.domain.resp.UserGroupMemberResp

/**
 * 用户组服务接口
 *
 * @author UIAM Team
 * @since 2026-03-21
 */
interface IUserGroupService {

    // ========== CRUD 基础操作 ==========

    /**
     * 创建用户组
     */
    fun create(req: CreateUserGroupReq): UserGroupResp

    /**
     * 更新用户组
     */
    fun updateByUuid(uuid: String, req: UpdateUserGroupReq): UserGroupResp

    /**
     * 删除用户组（软删除）
     */
    fun deleteByUuid(uuid: String): Boolean

    /**
     * 根据 UUID 查询
     */
    fun getByUuid(uuid: String): UserGroupResp?

    /**
     * 根据代码查询
     */
    fun getByCode(tenantId: Long, code: String): UserGroupResp?

    // ========== 分页查询 ==========
    // 列表入口已迁移 统一查询标准（listPageByFilter，携带 jOOQ 类型），
    // 留在具体实现 UserGroupServiceImpl 上，不进本 API 契约模块

    // ========== 成员管理 ==========

    /**
     * 添加用户到用户组
     */
    fun addUsers(groupId: String, userIds: List<String>): Int

    /**
     * 从用户组移除用户
     */
    fun removeUsers(groupId: String, userIds: List<String>): Int

    /**
     * 查询用户组成员列表
     */
    fun listMembersByUuid(uuid: String): List<UserGroupMemberResp>

    // ========== 角色管理 ==========

    /**
     * 分配角色给用户组
     */
    fun assignRole(groupId: String, roleId: String, createdBy: Long? = null): Boolean

    /**
     * 移除用户组角色
     */
    fun removeRole(groupId: String, roleId: String): Boolean

    /**
     * 获取用户组的角色列表
     */
    fun getGroupRoles(groupId: String): List<GroupRoleItemResp>

    // ========== 统计查询 ==========

    /**
     * 获取用户组统计信息
     */
    fun getStats(tenantId: Long, spaceId: String?): Map<String, Any?>
}
