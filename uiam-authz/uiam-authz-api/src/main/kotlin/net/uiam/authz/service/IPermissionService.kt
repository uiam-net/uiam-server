package net.uiam.authz.service

import net.uiam.authz.domain.enums.DataScopeEnum
import net.uiam.authz.domain.resp.DataScopeResult
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.domain.resp.PermissionResp

/**
 * 权限服务接口
 *
 * @author UIAM Team
 * @since 1.0.0
 */
interface IPermissionService {

    /**
     * 获取用户的所有有效角色
     *
     * @param userId 用户ID
     * @return 用户角色列表
     */
    fun getUserEffectiveRoles(userId: Long): List<RoleResp>

    /**
     * 获取用户的数据权限范围
     *
     * @param userId 用户ID
     * @return 数据权限结果
     */
    fun getUserDataScope(userId: Long): DataScopeResult

    /**
     * 检查用户是否拥有角色
     *
     * @param userId 用户ID
     * @param roleId 角色ID
     * @return 是否拥有该角色
     */
    fun hasRole(userId: Long, roleId: String): Boolean

    /**
     * 检查用户是否拥有任意角色
     *
     * @param userId 用户ID
     * @param roleIds 角色ID列表
     * @return 是否拥有任意角色
     */
    fun hasAnyRole(userId: Long, roleIds: List<String>): Boolean

    /**
     * 检查用户是否拥有指定角色代码
     *
     * @param userId 用户ID
     * @param roleCode 角色代码
     * @return 是否拥有该角色代码
     */
    fun hasRoleCode(userId: Long, roleCode: String): Boolean

    /**
     * 检查用户是否拥有任意角色代码
     *
     * @param userId 用户ID
     * @param roleCodes 角色代码列表
     * @return 是否拥有任意角色代码
     */
    fun hasAnyRoleCode(userId: Long, roleCodes: List<String>): Boolean

    /**
     * 合并多个角色的数据权限（取最大权限）
     *
     * @param scopes 数据权限范围列表
     * @return 合并后的最大权限
     */
    fun mergeDataScopes(scopes: List<DataScopeEnum>): DataScopeEnum

    /**
     * 获取用户的所有权限
     *
     * @param userId 用户ID
     * @return 用户权限列表（扁平结构）
     */
    fun getUserPermissions(userId: Long): List<PermissionResp>

    /**
     * 获取权限树（树形结构）
     *
     * 从数据库查询权限，并构建成树形结构
     *
     * @param spaceId 空间ID（可选）
     * @param tenantId 租户ID（可选）
     * @return 权限树节点列表
     */
    fun getPermissionTree(spaceId: Long?, tenantId: Long?): List<PermissionResp>
}
