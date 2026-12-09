package net.uiam.authz.security.expression

import java.io.Serializable
import org.springframework.security.access.PermissionEvaluator
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.stereotype.Component
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor
import net.uiam.authz.engine.ModelRoutedPermissionChecker
import net.uiam.core.context.RequestContext

/**
 * 授权模型感知的 PermissionEvaluator（Spring Security hasPermission 表达式的 PDP 桥）
 *
 * 启用标准惯用法（经 [net.uiam.authz.config.AuthzMethodSecurityConfig] 装配）：
 *
 * ```kotlin
 * @PreAuthorize("hasPermission(#doc, 'read')")            // 目标对象：ResourceDescriptor 或资源 uuid
 * @PreAuthorize("hasPermission(#uuid, 'document', 'read')") // (资源uuid, 资源类型, 动作)
 * ```
 *
 * 路由语义与 `@RequiresPermission` 切面一致：
 * - 空间绑定 RBAC → 保留 authorities `PERM_{code}` 快路径（覆盖 M2M），未命中回退存量查库；
 * - 空间绑定 ABAC/ACL → 策略引擎唯一权威，authorities 不再放行；
 * - fail-closed：无用户上下文（M2M 非 user_id claim）在非 RBAC 模型下一律拒绝。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Component
class UiamPermissionEvaluator(
    private val checker: ModelRoutedPermissionChecker,
) : PermissionEvaluator {

    override fun hasPermission(
        authentication: Authentication,
        targetDomainObject: Any?,
        permission: Any,
    ): Boolean {
        val action = permission as? String ?: return false
        return when (targetDomainObject) {
            null -> checkAction(authentication, action)
            is ResourceDescriptor -> checkResource(
                authentication, action, targetDomainObject.type, targetDomainObject.uuid,
            )
            is String -> checkResource(authentication, action, RESOURCE_TYPE_DEFAULT, targetDomainObject)
            else -> false
        }
    }

    override fun hasPermission(
        authentication: Authentication,
        targetId: Serializable,
        targetType: String,
        permission: Any,
    ): Boolean {
        val action = permission as? String ?: return false
        return checkResource(authentication, action, targetType, targetId.toString())
    }

    // ================================ 内部 ================================

    /** 动作级检查（无具体资源） */
    private fun checkAction(authentication: Authentication, action: String): Boolean {
        val userId = extractUserId(authentication) ?: return false
        if (boundModelRequiresEngine()) {
            return checker.hasPermission(userId, action)
        }
        // RBAC 空间：authorities 快路径（覆盖 M2M），未命中回退存量路径
        if (hasPermAuthority(authentication, action)) {
            return true
        }
        return checker.hasPermission(userId, action)
    }

    /** 资源级检查（带资源类型与 uuid 进判定；uuid 可空——ACL 模型对空 uuid 自行 NOT_APPLICABLE） */
    private fun checkResource(
        authentication: Authentication,
        action: String,
        resourceType: String,
        resourceUuid: String?,
    ): Boolean {
        val userId = extractUserId(authentication) ?: return false
        if (boundModelRequiresEngine()) {
            return checker.hasResourcePermission(userId, action, resourceType, resourceUuid)
        }
        if (hasPermAuthority(authentication, action)) {
            return true
        }
        return checker.hasResourcePermission(userId, action, resourceType, resourceUuid)
    }

    /**
     * 当前空间是否绑定非 RBAC 模型（此时策略引擎唯一权威）。
     * 与切面一致做 null 安全：解析异常/无空间上下文走 RBAC 存量路径。
     */
    private fun boundModelRequiresEngine(): Boolean {
        val model = checker.currentModel()
        return model == AuthzModelTypeEnum.ABAC || model == AuthzModelTypeEnum.ACL
    }

    /** authorities 是否含 `PERM_{code}`（M2M 主体在 RBAC 空间下的快路径） */
    private fun hasPermAuthority(authentication: Authentication, action: String): Boolean {
        return authentication.authorities.any { it.authority == "$PERM_PREFIX$action" }
    }

    /** 从 Authentication 提取 user_id（Jwt claim 优先，回退请求上下文；M2M 的 sub=clientId 非数字返回 null） */
    private fun extractUserId(authentication: Authentication): Long? {
        if (!authentication.isAuthenticated) {
            return null
        }
        val principal = authentication.principal
        val raw = when (principal) {
            is Jwt -> principal.claims["user_id"]?.toString()
            else -> principal?.toString()
        }
        return raw?.toLongOrNull() ?: RequestContext.getUserId()
    }

    companion object {
        private const val PERM_PREFIX = "PERM_"

        /** 目标只给 uuid 未给类型时的默认资源类型（与动作级检查的 `api` 占位对齐） */
        const val RESOURCE_TYPE_DEFAULT = "api"
    }
}
