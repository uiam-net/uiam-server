package net.uiam.agent.annotation

/**
 * MCP 工具权限校验注解
 *
 * 用于标记需要特定 MCP 工具权限才能访问的方法。
 * 校验时检查当前 Authentication 的 authorities 中是否包含 `PERM_{value}`。
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
@Target(AnnotationTarget.FUNCTION)
@Retention(AnnotationRetention.RUNTIME)
annotation class RequiresToolPermission(
    /**
     * 需要的工具权限代码（对应 agent_tools.required_permission）
     */
    val value: String
)
