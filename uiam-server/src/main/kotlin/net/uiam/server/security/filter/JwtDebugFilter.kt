package net.uiam.server.security.filter

import org.slf4j.LoggerFactory
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse

/**
 * JWT 认证调试过滤器
 *
 * 用于追踪JWT验证过程，帮助诊断401错误
 *
 * @author UIAM Team
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 2)  // 在RequestContextCleanupFilter与TenantResolverFilter之后
class JwtDebugFilter : OncePerRequestFilter() {

    private val logger = LoggerFactory.getLogger(JwtDebugFilter::class.java)

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain
    ) {
        val path = request.requestURI
        val authHeader = request.getHeader("Authorization")
        val tenantIdHeader = request.getHeader("X-Tenant-Id")
        val tenantCodeHeader = request.getHeader("X-Tenant-Code")

        logger.info("========== JwtDebugFilter ==========")
        logger.info("  Path: $path")
        logger.info("  Authorization header: ${if (authHeader != null) "Bearer <token>" else "null"}")
        logger.info("  X-Tenant-Id: $tenantIdHeader")
        logger.info("  X-Tenant-Code: $tenantCodeHeader")

        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            val token = authHeader.substring(7)
            logger.info("  Token length: ${token.length}")

            // 尝试解析JWT header（不签名验证，只提取信息）
            try {
                val parts = token.split(".")
                if (parts.size >= 2) {
                    val header = String(java.util.Base64.getUrlDecoder().decode(parts[0]))
                    logger.info("  JWT header: $header")
                }
            } catch (e: Exception) {
                logger.warn("  解析JWT header失败: ${e.message}")
            }
        }

        logger.info("====================================")

        filterChain.doFilter(request, response)
    }
}
