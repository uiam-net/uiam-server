package net.uiam.authz.security

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.service.PermissionCheckService
import net.uiam.core.util.SecurityUtils

/**
 * 权限上下文——当前用户的权限码集与超管判定
 *
 * 每次判定现查，不自建本地缓存。此前按用户缓存在本地的 ConcurrentHashMap 里，且全仓没有任何
 * 调用方清它：角色变更对已见用户不生效——回收角色后仍放行、授予角色后仍拒绝（2026-12-02 R12，
 * `@RequiresPermission` 收敛为单一切面后由 E2E 的 M2M RBAC 用例暴露：授角前的一次判定把空权限集
 * 永久缓存）。角色变更的失效由
 * [net.uiam.authz.service.PermissionCacheManagementService] 管理的共享缓存承担
 * （`getUserEffectiveRoles` 走 `user:roles`）。
 *
 * 数据范围走 [IPermissionService.getUserDataScope] 的 `user:dataScope` 缓存，不在此重复缓存。
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
@Component
class PermissionContext(
    private val permissionService: IPermissionService,
    @Suppress("unused") private val permissionCheckService: PermissionCheckService
) {

    private val logger = LoggerFactory.getLogger(PermissionContext::class.java)

    /**
     * 获取当前用户ID
     */
    fun getCurrentUserId(): String? {
        return SecurityUtils.getCurrentUserId()
    }

    /**
     * 获取当前租户ID
     */
    fun getCurrentTenantId(): String? {
        return SecurityUtils.getCurrentTenantId()
    }

    /**
     * 获取当前用户权限
     *
     * 委托 [IPermissionService.getUserPermissions] 的类别收窄展开：
     * system scope → 全量活跃码；tenant scope → category≠SYSTEM 租户边界内；
     * space scope → SPACE 类别；UNION 显式 role_permissions 绑定。
     * 返回具体权限码集（PermissionAspect 做字面 in 匹配），不再返回哨兵 "*"。
     */
    fun getUserPermissions(userId: String): Set<String> {
        try {
            val userIdLong = userId.toLongOrNull() ?: return emptySet()
            val permissions = permissionService.getUserPermissions(userIdLong)
                .mapNotNull { it.code }
                .toSet()

            logger.debug("加载用户权限成功: userId={}, permissions={}", userId, permissions)
            return permissions
        } catch (e: Exception) {
            logger.error("加载用户权限失败: userId={}", userId, e)
            return emptySet()
        }
    }

    /**
     * 判断当前用户是否为超级管理员
     */
    fun isCurrentUserSuperAdmin(): Boolean {
        val userId = getCurrentUserId() ?: return false
        return isUserSuperAdmin(userId)
    }

    /**
     * 判断用户是否为超级管理员
     */
    fun isUserSuperAdmin(userId: String): Boolean {
        try {
            val userIdLong = userId.toLongOrNull() ?: return false
            val roles = permissionService.getUserEffectiveRoles(userIdLong)
            return roles.any { it.isSystemScope() }
        } catch (e: Exception) {
            logger.error("检查用户超级管理员状态失败: userId={}", userId, e)
            return false
        }
    }
}
