package net.uiam.core.web

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.web.servlet.HandlerExceptionResolver

/**
 * 过滤器层的统一错误出口。
 *
 * Servlet 过滤器先于 DispatcherServlet，它抛出的业务异常到不了 `@RestControllerAdvice`，
 * 原样上抛只会逃逸到容器 `/error`，自己手写响应体又会绕开 problem+json 契约。
 * 本委托器把异常交给 MVC 的 `handlerExceptionResolver`，复用同一出口出 problem+json
 * （R15 的 `SpaceContextFilter` 首创，安全链拒绝出口、租户解析、限流、JWT / API Key 无效均沿用）。
 *
 * 解析器缺席、未接管或自身出错都返回 false，由调用方兜底——不让次生异常掩盖原异常。
 * 调用方以 `@Qualifier("handlerExceptionResolver") ObjectProvider<HandlerExceptionResolver>` 延迟注入：
 * 过滤器是安全链基础设施，不应在创建时就把 MVC 装配拉进依赖图。
 */
object MvcExceptionDelegate {

    private val logger = LoggerFactory.getLogger(MvcExceptionDelegate::class.java)

    /** 把异常交给 MVC 异常解析器；返回是否已被接管（响应已写）。 */
    fun resolve(
        resolvers: ObjectProvider<HandlerExceptionResolver>,
        request: HttpServletRequest,
        response: HttpServletResponse,
        ex: Exception,
    ): Boolean = try {
        val resolver = resolvers.ifAvailable ?: return false
        resolver.resolveException(request, response, null, ex) != null
    } catch (delegateEx: Exception) {
        logger.warn("委托 MVC 异常解析器失败，交还调用方兜底: {}", ex.javaClass.simpleName, delegateEx)
        false
    }
}
