package net.uiam.protocol.oidc.filter

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.businessProblem
import net.uiam.core.web.MvcExceptionDelegate
import tools.jackson.databind.json.JsonMapper
import java.nio.charset.StandardCharsets

/**
 * OIDC 网关 / 协议过滤器的统一 `problem+json` 错误出口辅助。
 *
 * 优先委托 MVC `HandlerExceptionResolver`（与 controller 走同一 `UniExceptionControllerAdvice` 出口）；
 * 当测试或容器环境未装配 `HandlerExceptionResolver` 时，写同构 RFC 9457 `application/problem+json` 回退体。
 */
internal object OidcFilterProblemSupport {

    private val objectMapper = JsonMapper.builder().build()

    fun writeProblem(
        exceptionResolvers: ObjectProvider<HandlerExceptionResolver>?,
        request: HttpServletRequest,
        response: HttpServletResponse,
        errorCode: ErrorCodeEnum,
        detail: String,
    ) {
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store")
        response.setHeader(HttpHeaders.PRAGMA, "no-cache")
        if (exceptionResolvers != null &&
            MvcExceptionDelegate.resolve(
                exceptionResolvers,
                request,
                response,
                businessProblem(errorCode, detail),
            )
        ) {
            return
        }
        response.status = errorCode.httpStatus
        response.characterEncoding = StandardCharsets.UTF_8.name()
        response.contentType = MediaType.APPLICATION_PROBLEM_JSON_VALUE
        val body = linkedMapOf(
            "type" to "/errors/${errorCode.problemCode}",
            "title" to errorCode.message,
            "status" to errorCode.httpStatus,
            "detail" to detail,
            "code" to errorCode.problemCode,
        )
        response.writer.write(objectMapper.writeValueAsString(body))
    }
}
