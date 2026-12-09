package net.uiam.dept.interceptor

/**
 * 数据范围注解
 *
 * 用于标记方法需要数据权限控制，拦截器会自动注入SQL条件
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Target(AnnotationTarget.FUNCTION, AnnotationTarget.TYPE)
@Retention(AnnotationRetention.RUNTIME)
annotation class DataScope(
    /**
     * 数据范围类型
     * - "dept": 部门数据权限
     * - "user": 用户数据权限
     * - "custom": 自定义数据权限
     */
    val type: String = "dept"
)
