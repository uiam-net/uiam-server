package net.uiam.authn.security

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.access.AccessDeniedException
import org.springframework.security.web.access.AccessDeniedHandler
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.core.web.MvcExceptionDelegate

/**
 * 默认安全链的已认证无权限出口。
 *
 * Spring Security 自带的 [org.springframework.security.web.access.AccessDeniedHandlerImpl] 只写 403，
 * 响应体为空。这里把 [AccessDeniedException] 原样交给 MVC 异常解析器（[MvcExceptionDelegate]），
 * 由 `UiamProblemBridgeAdvice` 出 403 problem+json（标准码 `forbidden`）——与控制器内
 * 方法安全抛出的同类异常走同一个出口。
 *
 * 解析器缺席 / 未接管 / 自身出错时退回只写状态码，与替换前一致。
 */
class ProblemAccessDeniedHandler(
    private val exceptionResolvers: ObjectProvider<HandlerExceptionResolver>,
) : AccessDeniedHandler {

    override fun handle(
        request: HttpServletRequest,
        response: HttpServletResponse,
        accessDeniedException: AccessDeniedException,
    ) {
        if (MvcExceptionDelegate.resolve(exceptionResolvers, request, response, accessDeniedException)) {
            return
        }
        response.status = HttpServletResponse.SC_FORBIDDEN
    }
}
