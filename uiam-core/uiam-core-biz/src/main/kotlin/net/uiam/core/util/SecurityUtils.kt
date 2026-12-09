package net.uiam.core.util

import net.uiam.core.context.RequestContext
import org.springframework.security.core.Authentication
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt

/**
 * 安全工具类
 *
 * 提供当前认证用户的相关信息获取方法
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
object SecurityUtils {

    /**
     * 获取当前认证信息
     */
    fun getAuthentication(): Authentication? {
        return SecurityContextHolder.getContext().authentication
    }

    /**
     * 获取当前用户 ID
     */
    fun getCurrentUserId(): String? {
        val authentication = getAuthentication() ?: return null

        // 一方 token 以用户名 / client_id 签发为 sub（createUserAuthentication），
        // 权限/审计所需的数字成员 ID 在 user_id（人类）或 membership_id（服务账号）claim 中；
        // 按 user_id → membership_id → sub 顺序回退。
        if (authentication.principal is Jwt) {
            val jwt = authentication.principal as Jwt
            return jwt.getClaimAsString("user_id")?.takeIf { it.isNotBlank() }
                ?: jwt.getClaimAsString("membership_id")?.takeIf { it.isNotBlank() }
                ?: jwt.subject
        }

        // 从 principal 中获取
        return authentication.principal?.toString()
    }

    /**
     * 获取当前用户名
     */
    fun getCurrentUsername(): String? {
        val authentication = getAuthentication() ?: return null
        return authentication.name
    }

    /**
     * 获取当前租户 ID
     *
     * 从 RequestContext 获取租户 ID（已被 TenantResolverFilter 和 RequestContextFilter 设置）
     */
    fun getCurrentTenantId(): String? {
        // 从 RequestContext 获取（已被过滤器链设置）
        // 注意：RequestContext.tenantId 是 Long 类型，需要转换为 String
        return RequestContext.getTenantId()?.toString()
    }

    /**
     * 获取当前空间 ID
     *
     * 从 RequestContext 获取空间 ID（已被 TenantResolverFilter 从 URL 路径提取）
     */
    fun getCurrentSpaceId(): String? {
        // 从 RequestContext 获取（已被过滤器链设置）
        return RequestContext.getSpaceId()?.toString()
    }

    /**
     * 获取当前用户的角色列表
     */
    fun getCurrentUserRoles(): List<String> {
        val authentication = getAuthentication() ?: return emptyList()

        return authentication.authorities
            .mapNotNull { it.authority }
            .filter { it.startsWith("ROLE_") && it.length > 5 }
            .map { it.substring(5) }
            .toList()
    }

    /**
     * 检查当前用户是否拥有指定角色
     */
    fun hasRole(role: String): Boolean {
        return getCurrentUserRoles().contains(role)
    }

    /**
     * 检查当前用户是否拥有任意角色
     */
    fun hasAnyRole(vararg roles: String): Boolean {
        return roles.any { hasRole(it) }
    }

    /**
     * 获取 JWT Token 的所有 Claims
     */
    fun getJwtClaims(): Map<String, Any>? {
        val authentication = getAuthentication() ?: return null

        if (authentication.principal is Jwt) {
            val jwt = authentication.principal as Jwt
            return jwt.claims
        }

        return null
    }

    /**
     * 获取指定 Claim 的值
     */
    fun getClaim(claimName: String): Any? {
        return getJwtClaims()?.get(claimName)
    }
}
