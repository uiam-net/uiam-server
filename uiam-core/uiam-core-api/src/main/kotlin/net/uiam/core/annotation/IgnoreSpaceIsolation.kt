package net.uiam.core.annotation

/**
 * 忽略 Space 数据隔离注解
 *
 * 标记不需要 space_id 自动过滤的 Mapper 方法或类。
 * 适用场景：
 * - 管理员查询所有空间的成员列表
 * - 跨空间统计报表
 * - 系统级定时任务
 * - 租户级角色/权限查询
 *
 * @param reason 忽略隔离的原因（用于审计和代码审查）
 * @author UIAM Team
 */
@Target(AnnotationTarget.FUNCTION, AnnotationTarget.CLASS)
@Retention(AnnotationRetention.RUNTIME)
annotation class IgnoreSpaceIsolation(
    val reason: String = ""
)
