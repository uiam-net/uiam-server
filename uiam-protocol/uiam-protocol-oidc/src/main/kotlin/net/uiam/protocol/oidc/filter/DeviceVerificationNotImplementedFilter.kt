package net.uiam.protocol.oidc.filter

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.ObjectProvider
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.web.filter.OncePerRequestFilter
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.core.domain.enums.ErrorCodeEnum

/**
 * `/oidc/device_verify` 501 `not_implemented` 拦截过滤器。
 *
 * 原由 SAS `.authenticated()` 触发 `HostedLoginEntryPoint` HTML 登录挑战；
 * 无状态 SPA 改造拆除全部服务端 HTML 页后，直到 Portal SPA `/device` 页上线前，
 * 本端点统一返回 501 `not_implemented` `problem+json`（不触发 HTML 重定向或会话）。
 */
class DeviceVerificationNotImplementedFilter(
    endpointUri: String = "/oidc/device_verify",
    private val exceptionResolvers: ObjectProvider<HandlerExceptionResolver>? = null,
) : OncePerRequestFilter() {

    private val matcher = PathPatternRequestMatcher.withDefaults().matcher(endpointUri)

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        if (!matcher.matches(request)) {
            filterChain.doFilter(request, response)
            return
        }
        OidcFilterProblemSupport.writeProblem(
            exceptionResolvers = exceptionResolvers,
            request = request,
            response = response,
            errorCode = ErrorCodeEnum.NOT_IMPLEMENTED,
            detail = "设备码确认端点暂未开放（请等待门户 /device 页面接入）",
        )
    }
}
