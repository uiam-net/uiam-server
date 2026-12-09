package net.uiam.authz.config

import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.access.expression.method.DefaultMethodSecurityExpressionHandler
import org.springframework.security.access.expression.method.MethodSecurityExpressionHandler
import org.springframework.security.access.hierarchicalroles.RoleHierarchy
import net.uiam.authz.security.expression.UiamPermissionEvaluator

/**
 * 方法安全表达式装配（多模型权限系统的 Spring Security 表达式层）
 *
 * Spring Security 7 的 `@EnableMethodSecurity`（见 authn 模块 SecurityConfig）在容器中
 * 存在 `MethodSecurityExpressionHandler` bean 时整体替换默认处理器——这里注册带
 * [UiamPermissionEvaluator] 的处理器，使 `@PreAuthorize("hasPermission(...)")`
 * 按 space 绑定的授权模型路由判定（RBAC/ABAC/ACL）。
 *
 * 仅替换表达式处理器，不触碰拦截器/pointcut 注册；`@PreAuthorize` 的
 * hasRole/hasAuthority 等内建表达式行为不变（如容器存在 RoleHierarchy 仍会注入，
 * 当前项目未定义）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Configuration
class AuthzMethodSecurityConfig {

    @Bean
    fun methodSecurityExpressionHandler(
        permissionEvaluator: UiamPermissionEvaluator,
        roleHierarchy: ObjectProvider<RoleHierarchy>,
    ): MethodSecurityExpressionHandler {
        val handler = DefaultMethodSecurityExpressionHandler()
        handler.setPermissionEvaluator(permissionEvaluator)
        roleHierarchy.ifAvailable(handler::setRoleHierarchy)
        return handler
    }
}
