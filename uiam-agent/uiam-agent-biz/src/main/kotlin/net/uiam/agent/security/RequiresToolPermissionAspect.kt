package net.uiam.agent.security

import org.aspectj.lang.ProceedingJoinPoint
import org.aspectj.lang.annotation.Around
import org.aspectj.lang.annotation.Aspect
import org.slf4j.LoggerFactory
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Component
import net.uiam.agent.annotation.RequiresToolPermission
import net.uiam.core.exception.AuthorizationException

/**
 * MCP 工具权限校验切面
 *
 * 处理 [RequiresToolPermission] 注解：检查当前 Authentication 的 authorities 中
 * 是否包含 `PERM_{value}`，未命中则抛 [AuthorizationException]。
 *
 * 与 authz 模块的 PermissionValidationAspect 不同，这里仅做 authorities 快路径匹配
 * （零 DB），适用于 MCP 工具调用这种「权限已在 JWT converter 阶段注入」的场景。
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
@Aspect
@Component
class RequiresToolPermissionAspect {

    private val logger = LoggerFactory.getLogger(RequiresToolPermissionAspect::class.java)

    companion object {
        private const val PERM_PREFIX = "PERM_"
    }

    @Around("@annotation(req)")
    fun check(joinPoint: ProceedingJoinPoint, req: RequiresToolPermission): Any? {
        val auth = SecurityContextHolder.getContext().authentication
        if (auth == null || !auth.isAuthenticated) {
            logger.warn("MCP 工具权限校验失败: 未登录")
            throw AuthorizationException(message = "未登录或登录已过期")
        }

        val required = "$PERM_PREFIX${req.value}"
        val hasPerm = auth.authorities.any { it.authority == required }
        if (!hasPerm) {
            logger.warn(
                "MCP 工具权限校验失败: principal={}, required={}",
                auth.name, required
            )
            throw AuthorizationException(message = "缺少工具权限: ${req.value}")
        }
        return joinPoint.proceed()
    }
}
