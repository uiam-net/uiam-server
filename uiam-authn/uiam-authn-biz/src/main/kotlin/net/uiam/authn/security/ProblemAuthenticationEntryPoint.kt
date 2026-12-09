package net.uiam.authn.security

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpHeaders
import org.springframework.security.core.AuthenticationException
import org.springframework.security.web.AuthenticationEntryPoint
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.core.web.MvcExceptionDelegate
import tech.zhenbei.unilibs.rest.problem.ProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 默认安全链的未认证出口。
 *
 * Spring Security 自带的出口（resource server 的 BearerTokenAuthenticationEntryPoint）只写
 * 401 状态码和 `WWW-Authenticate` 头，响应体为空——调用方拿不到统一的 problem+json 业务码。
 * 这里改为委托 MVC 异常解析器（[MvcExceptionDelegate]）：未登录访问受保护资源 →
 * 401 problem+json，标准码 `unauthorized`。
 *
 * `WWW-Authenticate: Bearer` 质询头保留（RFC 6750，客户端据此发起 Bearer 认证）。
 * 解析器缺席 / 未接管 / 自身出错时退回只写状态码，与替换前一致。
 */
class ProblemAuthenticationEntryPoint(
    private val exceptionResolvers: ObjectProvider<HandlerExceptionResolver>,
) : AuthenticationEntryPoint {

    override fun commence(
        request: HttpServletRequest,
        response: HttpServletResponse,
        authException: AuthenticationException,
    ) {
        if (!response.containsHeader(HttpHeaders.WWW_AUTHENTICATE)) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer")
        }
        if (MvcExceptionDelegate.resolve(exceptionResolvers, request, response, ProblemException(ProblemCodes.UNAUTHORIZED))) {
            return
        }
        response.status = HttpServletResponse.SC_UNAUTHORIZED
    }
}
