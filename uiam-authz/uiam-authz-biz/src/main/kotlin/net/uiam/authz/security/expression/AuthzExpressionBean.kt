package net.uiam.authz.security.expression

import org.springframework.stereotype.Component
import net.uiam.authz.engine.ModelRoutedPermissionChecker
import net.uiam.core.context.RequestContext

/**
 * 授权模型感知的 SpEL 表达式 bean（`@authz`）
 *
 * Spring Security `@PreAuthorize` / `@PostAuthorize` 的模型路由入口，
 * 与 `@RequiresPermission` 切面共享同一条判定链（`ModelRoutedPermissionChecker` →
 * `PolicyDecisionService`），空间绑定 RBAC/ABAC/ACL 时各自按对应模型裁决：
 *
 * ```kotlin
 * @PreAuthorize("@authz.hasPermission('doc:read')")                       // 动作级（OR）
 * @PreAuthorize("@authz.hasAllPermissions('doc:read', 'doc:write')")     // 动作级（AND）
 * @PreAuthorize("@authz.hasResourcePermission('read', 'document', #uuid)") // 资源级
 * ```
 *
 * 未登录（无用户上下文）一律拒绝；角色检查请继续用 Spring Security 内建
 * `hasRole`/`hasAuthority`（角色与空间绑定模型正交）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Component("authz")
class AuthzExpressionBean(
    private val checker: ModelRoutedPermissionChecker,
) {

    /**
     * 动作级检查：命中任一权限码即放行（OR 语义）
     */
    fun hasPermission(vararg codes: String): Boolean {
        val userId = RequestContext.getUserId() ?: return false
        return codes.isNotEmpty() && codes.any { checker.hasPermission(userId, it) }
    }

    /**
     * 动作级检查：要求全部权限码命中（AND 语义）
     */
    fun hasAllPermissions(vararg codes: String): Boolean {
        val userId = RequestContext.getUserId() ?: return false
        return codes.isNotEmpty() && codes.all { checker.hasPermission(userId, it) }
    }

    /**
     * 资源级检查：把资源类型与 uuid 带进判定（ACL 按资源定位条目、ABAC 条件可引用 resource 属性）
     */
    fun hasResourcePermission(action: String, resourceType: String, resourceUuid: String?): Boolean {
        val userId = RequestContext.getUserId() ?: return false
        return checker.hasResourcePermission(userId, action, resourceType, resourceUuid)
    }
}
