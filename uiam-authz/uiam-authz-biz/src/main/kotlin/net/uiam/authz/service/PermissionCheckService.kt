package net.uiam.authz.service

import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import org.slf4j.LoggerFactory
import org.springframework.cache.CacheManager
import org.springframework.cache.annotation.Cacheable
import org.springframework.stereotype.Service

/**
 * 权限检查服务
 *
 * 提供高效的权限验证功能，支持缓存
 *
 * scope 驱动权限绕过机制：
 * - system scope 角色: 拥有所有权限，直接返回 true
 * - tenant/space scope 角色: 由 PermissionServiceImpl.getUserPermissions 按 category 过滤
 * - 无 scope 角色: 需要查询 role_permissions 表
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Service
open class PermissionCheckService(
    private val roleRepository: RoleRepository,
    private val subjectRoleRepository: SubjectRoleRepository,
    private val cacheManager: CacheManager
) {
    private val logger = LoggerFactory.getLogger(PermissionCheckService::class.java)

    /**
     * 检查用户是否拥有指定权限
     *
     * 超级管理员权限绕过逻辑（性能优先）：
     * 1. 检查用户角色是否有 scope（all_permissions_scope 不为空）
     * 2. 如果有，直接返回 true（无需查询权限表）
     * 3. 否则，查询角色关联的权限
     *
     * @param userId 用户 ID
     * @param permissionCode 权限代码
     * @return 是否拥有权限
     */
    @Cacheable(value = ["permission:check"], key = "#userId + ':' + #permissionCode")
    fun hasPermission(userId: Long, permissionCode: String): Boolean {
        // 获取用户的所有角色（一次查询），沿父链展开祖先（RBAC1：子角色继承祖先权限与 scope）
        val userRoles = roleRepository.findRolesWithAncestors(getUserRoles(userId))

        // 检查是否有 scope 驱动的角色（all_permissions_scope 不为空）
        if (userRoles.any { it.hasScope() }) {
            logger.debug("scope 驱动权限绕过: userId={}, permission={}", userId, permissionCode)
            return true
        }

        // 常规权限检查（查询 role_permissions 表）
        if (userRoles.isEmpty()) {
            return false
        }

        // 获取所有角色（含继承祖先）关联的权限代码
        val roleIds = userRoles.mapNotNull { it.id }
        val permissions = roleRepository.findPermissionsByRoleIds(roleIds)

        return permissions.any { it.code == permissionCode }
    }

    /**
     * 检查用户是否拥有指定权限中的任意一个
     *
     * @param userId 用户 ID
     * @param permissionCodes 权限代码列表
     * @return 是否拥有任意权限
     */
    fun hasAnyPermission(userId: Long, permissionCodes: List<String>): Boolean {
        return permissionCodes.any { hasPermission(userId, it) }
    }

    /**
     * 检查用户是否拥有指定权限中的全部
     *
     * @param userId 用户 ID
     * @param permissionCodes 权限代码列表
     * @return 是否拥有全部权限
     */
    fun hasAllPermissions(userId: Long, permissionCodes: List<String>): Boolean {
        return permissionCodes.all { hasPermission(userId, it) }
    }

    /**
     * 获取用户的所有角色
     */
    fun getUserRoles(userId: Long): List<RoleEntity> {
        val roleIds = subjectRoleRepository.findRoleIdsByUser(userId)
        if (roleIds.isEmpty()) {
            return emptyList()
        }

        // 绑定可见性加载（tenant 0 内置全局角色 + 当前租户）——普通租户谓词会
        // 过滤掉 tenant 0 的 system_admin 等，导致 scope 绕过失效（查库判定与
        // JWT authorities 路径不一致，2026-09-17 活库验证发现并修复）
        return roleRepository.findRolesByIdsForBinding(roleIds)
    }

    /**
     * 获取用户的所有权限代码
     *
     * @param userId 用户 ID
     * @return 权限代码列表
     */
    @Cacheable(value = ["user:permissions"], key = "#userId")
    fun getUserPermissions(userId: Long): Set<String> {
        // 含继承祖先（RBAC1）：父角色权限同样计入用户权限集
        val userRoles = roleRepository.findRolesWithAncestors(getUserRoles(userId))
        if (userRoles.isEmpty()) {
            return emptySet()
        }

        val roleIds = userRoles.mapNotNull { it.id }
        val permissions = roleRepository.findPermissionsByRoleIds(roleIds)

        return permissions.mapNotNull { it.code }.toSet()
    }

    /**
     * 清除用户的所有权限缓存
     *
     * 当用户角色或权限变更时调用此方法，确保缓存一致性
     *
     * @param userId 用户 ID
     */
    fun clearPermissionCache(userId: Long) {
        try {
            // 清除 permission:check 缓存（单权限检查缓存）
            val permissionCheckCache = cacheManager.getCache("permission:check")
            if (permissionCheckCache != null) {
                // 清除该用户的所有权限检查缓存
                // 由于缓存 key 是 userId:permissionCode 的格式，需要逐个清除
                // 更高效的方式是清除整个缓存区域，然后重新加载
                permissionCheckCache.clear()
                logger.debug("Cleared permission:check cache for user: {}", userId)
            }

            // 清除 user:permissions 缓存（用户所有权限集合缓存）
            val userPermissionsCache = cacheManager.getCache("user:permissions")
            if (userPermissionsCache != null) {
                userPermissionsCache.evict(userId)
                logger.debug("Cleared user:permissions cache for user: {}", userId)
            }
        } catch (e: Exception) {
            logger.error("Failed to clear permission cache for user: {}", userId, e)
        }
    }

    /**
     * 清除用户的特定权限缓存
     *
     * @param userId 用户 ID
     * @param permissionCode 权限代码
     */
    fun clearPermissionCache(userId: Long, permissionCode: String) {
        try {
            val permissionCheckCache = cacheManager.getCache("permission:check")
            if (permissionCheckCache != null) {
                val key = "$userId:$permissionCode"
                permissionCheckCache.evict(key)
                logger.debug("Cleared specific permission cache: {}", key)
            }
        } catch (e: Exception) {
            logger.error(
                "Failed to clear specific permission cache for user: {}, permission: {}",
                userId, permissionCode, e
            )
        }
    }

    /**
     * 清除所有权限缓存
     *
     * 用于权限配置全局变更后的缓存刷新
     */
    fun clearAllPermissionCache() {
        try {
            val permissionCheckCache = cacheManager.getCache("permission:check")
            permissionCheckCache?.clear()

            val userPermissionsCache = cacheManager.getCache("user:permissions")
            userPermissionsCache?.clear()

            logger.info("Cleared all permission caches")
        } catch (e: Exception) {
            logger.error("Failed to clear all permission caches", e)
        }
    }
}
