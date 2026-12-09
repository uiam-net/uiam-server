package net.uiam.bridge.tunnel

import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.http.HttpStatus
import org.springframework.http.server.ServletServerHttpRequest
import org.springframework.http.server.ServletServerHttpResponse
import org.springframework.security.authentication.AnonymousAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Component
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.HandlerMapping
import org.springframework.web.socket.WebSocketHandler
import org.springframework.web.socket.server.HandshakeInterceptor
import net.uiam.bridge.security.BridgeSourceGuard
import net.uiam.core.web.MvcExceptionDelegate
import tech.zhenbei.unilibs.rest.problem.ProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 隧道握手守卫（legacy ERP sidecar bridge，`/v1/bridge/sources/{sourceUuid}/tunnel`）。
 *
 * `/v1` 前缀已被 SecurityConfig 的 JWT 认证规则（authenticated()）保护（本拦截器
 * 不重复做认证），但 WebSocket 握手升级请求还要先经本拦截器做源强绑定
 * （fail-closed，同 [BridgeSourceGuard.requireBound]）：
 * - 已认证但凭证与源不匹配 → `ProblemException(bridge_source_forbidden)` 经
 *   [MvcExceptionDelegate] 交 MVC 异常解析器出 problem+json（单一错误出口），
 *   握手拒绝（返回 false）；
 * - 匿名主体（防御性：生产上 `/v1` 不可能匿名）→ 401 unauthorized problem；
 * - path 变量缺失 → 同匿名处理；
 * - 校验通过 → 源内部 id 写入握手 attributes（[BridgeTunnelWebSocketHandler]
 *   建立会话时直取，避免 WebSocket 线程再查库）。
 *
 * `SecurityConfig.kt` 刻意不改动：隧道握手天然复用 `/v1` 的 authenticated() 规则。
 *
 * @author UIAM Team
 */
@Component
class BridgeTunnelHandshakeInterceptor(
    private val guard: BridgeSourceGuard,
    @param:Qualifier("handlerExceptionResolver")
    private val exceptionResolvers: ObjectProvider<HandlerExceptionResolver>,
) : HandshakeInterceptor {

    override fun beforeHandshake(
        request: org.springframework.http.server.ServerHttpRequest,
        response: org.springframework.http.server.ServerHttpResponse,
        wsHandler: WebSocketHandler,
        attributes: MutableMap<String, Any>,
    ): Boolean {
        val sourceUuid = readSourceUuid(request, attributes)
            ?: return reject(request, response, ProblemException(ProblemCodes.UNAUTHORIZED), HttpStatus.UNAUTHORIZED)
        val authentication = SecurityContextHolder.getContext().authentication
        if (authentication == null || authentication is AnonymousAuthenticationToken) {
            return reject(request, response, ProblemException(ProblemCodes.UNAUTHORIZED), HttpStatus.UNAUTHORIZED)
        }
        val source = try {
            guard.requireBound(sourceUuid)
        } catch (ex: ProblemException) {
            return reject(request, response, ex, HttpStatus.FORBIDDEN)
        }
        val sourceId = source.id
            ?: return reject(request, response, ProblemException(ProblemCodes.UNAUTHORIZED), HttpStatus.FORBIDDEN)
        attributes[ATTR_SOURCE_ID] = sourceId
        attributes[ATTR_SOURCE_UUID] = sourceUuid
        return true
    }

    override fun afterHandshake(
        request: org.springframework.http.server.ServerHttpRequest,
        response: org.springframework.http.server.ServerHttpResponse,
        wsHandler: WebSocketHandler,
        exception: Exception?,
    ) {
        // 握手后无需清理（SecurityContext 由框架管理，attributes 随会话生命周期）
    }

    // ================================ private ================================

    /**
     * path 变量里的 sourceUuid。Spring 的握手 attributes map 以空 map 起始，URI 模板
     * 变量实际由 URL handler mapping 写在 servlet request attributes 上
     * （`URI_TEMPLATE_VARIABLES_ATTRIBUTE`），故先读 servlet attributes、再兜底握手 attributes。
     */
    private fun readSourceUuid(request: org.springframework.http.server.ServerHttpRequest, attributes: Map<String, Any>): String? {
        val uriVars = (request as? ServletServerHttpRequest)?.servletRequest
            ?.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE) as? Map<*, *>
            ?: attributes[HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE] as? Map<*, *>
        return uriVars?.get(PATH_VARIABLE_SOURCE_UUID) as? String
    }

    /** 拒绝握手：problem+json 体走唯一错误出口（解析器缺席/未接管时保留 fallback 状态码） */
    private fun reject(
        request: org.springframework.http.server.ServerHttpRequest,
        response: org.springframework.http.server.ServerHttpResponse,
        ex: ProblemException,
        fallbackStatus: HttpStatus,
    ): Boolean {
        response.setStatusCode(fallbackStatus)
        val servletRequest = (request as? ServletServerHttpRequest)?.servletRequest
        val servletResponse = (response as? ServletServerHttpResponse)?.servletResponse
        if (servletRequest != null && servletResponse != null &&
            MvcExceptionDelegate.resolve(exceptionResolvers, servletRequest, servletResponse, ex)
        ) {
            return false
        }
        logger.warn("bridge tunnel handshake rejected: code={} status={}", ex.code, fallbackStatus.value())
        return false
    }

    companion object {
        private val logger = LoggerFactory.getLogger(BridgeTunnelHandshakeInterceptor::class.java)

        /** 握手 attributes：源内部 id（内部使用，不出网） */
        const val ATTR_SOURCE_ID = "uiam.bridge.tunnel.sourceId"

        /** 握手 attributes：源 uuid（内部使用，不出网） */
        const val ATTR_SOURCE_UUID = "uiam.bridge.tunnel.sourceUuid"

        private const val PATH_VARIABLE_SOURCE_UUID = "sourceUuid"
    }
}
