package net.uiam.authz.annotation

import net.uiam.authz.domain.enums.UserRoleEnum

/**
 * 角色权限注解
 *
 * 用于标注Controller方法或类所需的访问角色。
 * 可以在方法级别或类级别使用，方法级别会覆盖类级别。
 *
 * 使用示例：
 * ```
 * @RequireRole(UserRoleEnum.SYSTEM_ADMIN)
 * fun someSysMethod() { ... }
 *
 * @RequireRole([UserRoleEnum.TENANT_ADMIN, UserRoleEnum.SYSTEM_ADMIN])
 * fun someSharedMethod() { ... }
 * ```
 *
 * @author UIAM Team
 * @since 2026-02-05
 */
@Target(AnnotationTarget.FUNCTION, AnnotationTarget.CLASS)
@Retention(AnnotationRetention.RUNTIME)
annotation class RequireRole(
    /**
     * 需要的角色列表
     *
     * 用户至少需要拥有其中一个角色才能访问。
     * 如果不指定，默认为所有已登录用户可访问。
     */
    vararg val roles: UserRoleEnum = [],

    /**
     * 逻辑运算符
     *
     * - AND: 用户需要拥有所有指定的角色
     * - OR: 用户只需要拥有其中一个角色即可（默认）
     */
    val logical: LogicalOperator = LogicalOperator.OR
) {

    /**
     * 逻辑运算符
     */
    enum class LogicalOperator {
        /**
         * 且：需要拥有所有角色
         */
        AND,

        /**
         * 或：拥有任一角色即可
         */
        OR
    }
}
