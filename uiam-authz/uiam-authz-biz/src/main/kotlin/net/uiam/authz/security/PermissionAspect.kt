package net.uiam.authz.security

import net.uiam.authz.annotation.RequiresDataPermission
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.engine.ModelRoutedPermissionChecker
import net.uiam.core.exception.PermissionDeniedException
import org.aspectj.lang.ProceedingJoinPoint
import org.aspectj.lang.annotation.Around
import org.aspectj.lang.annotation.Aspect
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.security.access.AccessDeniedException
import org.springframework.stereotype.Component

/**
 * 权限校验切面——`@RequiresPermission` 的唯一执行方
 *
 * 拦截 @RequiresPermission 注解进行权限校验（@RequiresDataPermission 由 DataPermissionAspect 执行）。
 *
 * system scope 角色（system_admin）直接绕过所有权限检查（性能优化）。
 * tenant/space scope 角色通过 getUserPermissions 返回的权限集合进行判断。
 *
 * 多模型路由（space-bound authz models）：当前空间绑定非 RBAC 模型时，
 * 权限码判定逐项路由到 ModelRoutedPermissionChecker；RBAC 绑定路径行为不变。
 *
 * 2026-12-02（R12）：并行的 PermissionValidationAspect（JWT PERM_ authorities 快路径 + DB 回退）
 * 已删除。两个切面同时拦截同一注解、又都没有声明顺序，每次调用判两遍，且谁先跑谁定异常类型
 * （同一个「无权限」对外可能是 permission_denied 也可能是 access_denied）；两者判定的并集恒等于
 * 本切面（对方能放行的本切面必判），删除不改变任何授权结果。
 * 守卫 RequiresPermissionSingleAspectGuardTest 防止再次出现双切面。
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
@Aspect
@Component
class PermissionAspect(
    private val permissionContext: PermissionContext,
    private val modelRoutedChecker: ModelRoutedPermissionChecker,
    @Value("\${uiam.security.permission-gate.enabled:false}")
    private val permissionGateEnabled: Boolean = false
) {

    private val logger = LoggerFactory.getLogger(PermissionAspect::class.java)

    /**
     * 拦截 @RequiresPermission 注解
     */
    @Around("@annotation(requirePermission)")
    fun checkPermission(joinPoint: ProceedingJoinPoint, requirePermission: RequiresPermission): Any? {
        // permission-gate P12：统一 kill switch——关闭时注解纯装饰，铺开 = 配置翻转
        if (!permissionGateEnabled) {
            return joinPoint.proceed()
        }
        val userId = permissionContext.getCurrentUserId()
        val tenantId = permissionContext.getCurrentTenantId()

        // system scope 角色直接绕过（拥有所有权限；全模型一致的显式超管路径）
        if (isSystemScopeUser(userId, tenantId)) {
            logger.debug("system scope 权限绕过: userId={}, tenantId={}", userId, tenantId)
            return joinPoint.proceed()
        }

        if (userId == null) {
            throw AccessDeniedException("用户未认证")
        }

        // 空间绑定非 RBAC 模型：逐权限路由决策引擎（PERMIT 才放行，fail-closed；null 安全走存量路径）
        val boundModel = modelRoutedChecker.currentModel()
        if (boundModel == AuthzModelTypeEnum.ABAC || boundModel == AuthzModelTypeEnum.ACL) {
            val userIdLong = userId.toLongOrNull()
            val routedPermissions = requirePermission.value.toList()
            val routedHasPermission = if (userIdLong == null) {
                false
            } else if (requirePermission.requireAll) {
                routedPermissions.all { modelRoutedChecker.hasPermission(userIdLong, it) }
            } else {
                routedPermissions.any { modelRoutedChecker.hasPermission(userIdLong, it) }
            }
            if (!routedHasPermission) {
                logger.warn(
                    "权限不足(模型路由): userId={}, tenantId={}, required={}",
                    userId, tenantId, routedPermissions
                )
                throw PermissionDeniedException("权限不足")
            }
            return joinPoint.proceed()
        }

        val userPermissions = permissionContext.getUserPermissions(userId)

        val requiredPermissions = requirePermission.value.toList()

        val hasPermission = if (requirePermission.requireAll) {
            requiredPermissions.all { it in userPermissions }
        } else {
            requiredPermissions.any { it in userPermissions }
        }

        if (!hasPermission) {
            logger.warn(
                "权限不足: userId={}, tenantId={}, required={}, userPermissions={}",
                userId, tenantId, requiredPermissions, userPermissions
            )
            throw PermissionDeniedException("权限不足")
        }

        return joinPoint.proceed()
    }

    /**
     * 判断用户是否为 system scope
     */
    private fun isSystemScopeUser(userId: String?, tenantId: String?): Boolean {
        if (userId == null || tenantId == null) return false
        return permissionContext.isUserSuperAdmin(userId)
    }
}
