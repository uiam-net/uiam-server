package net.uiam.authz.annotation

/**
 * 权限校验注解
 *
 * 用于标记需要特定权限才能访问的方法
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
@Target(AnnotationTarget.FUNCTION, AnnotationTarget.CLASS)
@Retention(AnnotationRetention.RUNTIME)
annotation class RequiresPermission(
    /**
     * 需要的权限代码（支持多个，OR 关系）
     */
    val value: Array<String>,

    /**
     * 权限类型（可选，用于指定权限类型）
     */
    val type: String = "api",

    /**
     * 是否需要所有权限（AND 关系）
     */
    val requireAll: Boolean = false
)
