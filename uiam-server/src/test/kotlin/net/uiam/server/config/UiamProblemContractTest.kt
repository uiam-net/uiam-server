package net.uiam.server.config

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.Mockito
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.core.MethodParameter
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.http.ResponseEntity
import org.springframework.security.access.AccessDeniedException
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.web.HttpMediaTypeNotAcceptableException
import org.springframework.web.HttpMediaTypeNotSupportedException
import org.springframework.web.bind.annotation.CookieValue
import org.springframework.web.bind.MissingRequestCookieException
import org.springframework.web.bind.MissingRequestHeaderException
import org.springframework.web.bind.MissingPathVariableException
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.context.request.async.AsyncRequestTimeoutException
import tech.zhenbei.unilibs.rest.problem.Lang
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.PermissionDeniedException
import net.uiam.core.exception.UiamProblemCodes
import net.uiam.core.exception.TenantMismatchException
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.problem.Problem
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tech.zhenbei.unilibs.rest.problem.ProblemRegistry
import tech.zhenbei.unilibs.rest.problem.negotiateLang
import tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice
import tools.jackson.databind.json.JsonMapper

/**
 * REST 错误契约（R6 problem+json，2026-10-31 换接）守卫：
 * - ErrorCodeEnum 全量业务码装配期注册（未注册码出口兜底 502，注册缺漏即红）；
 * - throwError 抛 ProblemException（R7：int 码族退出响应路径）；
 * - 桥接 advice 的 AccessDenied / UiamException 出 problem+json，租户安全审计不回归。
 */
class UiamProblemContractTest {

    @Suppress("UNCHECKED_CAST")
    private val auditProvider = Mockito.mock(ObjectProvider::class.java) as ObjectProvider<IAuditLogService>

    private val auditService = Mockito.mock(IAuditLogService::class.java)

    private val bridge = UiamProblemBridgeAdvice(auditProvider)

    private fun request(uri: String = "/v1/test") = MockHttpServletRequest("GET", uri)

    @Test
    fun `every error code enum is registered with its http status`() {
        UiamProblemCodes.registerAll()

        ErrorCodeEnum.entries
            .filter { it != ErrorCodeEnum.SUCCESS }
            .forEach { code ->
                assertEquals(
                    code.httpStatus,
                    ProblemRegistry.statusForCode(code.problemCode),
                    "业务码 ${code.problemCode} 未按 httpStatus=${code.httpStatus} 注册（未注册码出口兜底 502）",
                )
            }
    }

    @Test
    fun `throwError emits ProblemException carrying problem code`() {
        val ex = try {
            throwError(ErrorCodeEnum.USER_NOT_FOUND)
            error("unreachable")
        } catch (e: ProblemException) {
            e
        }
        assertEquals("user_not_found", ex.code)
        assertEquals(ErrorCodeEnum.USER_NOT_FOUND.message, ex.detail) // 无自定义消息时 detail = 枚举默认文案

        val withMessage = try {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "用户名长度必须在 %d 到 %d 之间", 3, 20)
            error("unreachable")
        } catch (e: ProblemException) {
            e
        }
        assertEquals("validation_error", withMessage.code)
        assertEquals("用户名长度必须在 3 到 20 之间", withMessage.detail)
    }

    @Test
    fun `access denied maps to forbidden problem json`() {
        val response = bridge.handleAccessDenied(AccessDeniedException("denied"), request())

        assertEquals(HttpStatus.FORBIDDEN, response.statusCode)
        assertEquals(MediaType.APPLICATION_PROBLEM_JSON, response.headers.contentType)
        val body = response.body!!
        assertEquals("forbidden", body.code)
        assertEquals(403, body.status)
        assertEquals("权限不足", body.detail)
        assertEquals("/errors/forbidden", body.type)
    }

    @Test
    fun `permission denied exception maps to forbidden problem json`() {
        val response = bridge.handlePermissionDenied(PermissionDeniedException("无权访问该组织的数据"), request())

        assertEquals(HttpStatus.FORBIDDEN, response.statusCode)
        assertEquals(MediaType.APPLICATION_PROBLEM_JSON, response.headers.contentType)
        val body = response.body ?: error("response body should not be null")
        assertEquals("forbidden", body.code)
        assertEquals(403, body.status)
        assertEquals("无权访问该组织的数据", body.detail)
        assertEquals("/errors/forbidden", body.type)
    }

    @Test
    fun `permission denied exception with blank message falls back to default detail`() {
        val response = bridge.handlePermissionDenied(PermissionDeniedException("   "), request())

        assertEquals(HttpStatus.FORBIDDEN, response.statusCode)
        assertEquals(MediaType.APPLICATION_PROBLEM_JSON, response.headers.contentType)
        val body = response.body ?: error("response body should not be null")
        assertEquals("forbidden", body.code)
        assertEquals(403, body.status)
        assertEquals("权限不足", body.detail)
        assertEquals("/errors/forbidden", body.type)
    }

    @Test
    fun `uiam exception maps error code and audits tenant safety violation`() {
        `when`(auditProvider.ifAvailable).thenReturn(auditService)

        val response = bridge.handleUiamException(
            TenantMismatchException(jwtTenantId = 1L, declaredTenantId = 2L),
            request(),
        )

        assertEquals(HttpStatus.FORBIDDEN, response.statusCode)
        assertEquals(MediaType.APPLICATION_PROBLEM_JSON, response.headers.contentType)
        val body = response.body!!
        assertEquals("tenant_mismatch", body.code)
        assertEquals(403, body.status)
        assertTrue(body.detail.isNotBlank())

        // 租户安全违规必须落 SECURITY 审计（P0 方案 S6，自旧 GlobalExceptionHandler 原样迁移）
        val captor = org.mockito.kotlin.argumentCaptor<AuditLogEntity>()
        org.mockito.kotlin.verify(auditService).saveAsync(captor.capture())
        assertEquals(AuditTypeEnum.SECURITY.code, captor.firstValue.auditType)
        assertEquals(403, captor.firstValue.responseCode)
    }

    /**
     * R10：库出口没覆盖的框架层客户端错误此前落入兜底 500——`GET /consent` 不带
     * `Accept: text/html` 得到的是 500 `internal` 而不是 406。桥接 advice 只补库出口
     * 没有覆盖的类：406 / 400（Content-Type 不支持、缺 Header / Cookie / 路径变量）/
     * 503（异步超时）。框架原始文案不进 `detail`（面向调用方的业务文案），只进 `debug`，
     * 与库出口同约定。
     */
    @Test
    fun `framework client errors unmapped by the unified exit keep their own status`() {
        UiamProblemCodes.registerAll()
        val request = request()
        val lang: Lang = negotiateLang(request.getParameter("lang"), request.getHeader("Accept-Language"))

        fun assertProblem(response: ResponseEntity<Problem>, status: Int, code: String, debugFragment: String = "") {
            assertEquals(status, response.statusCode.value(), "HTTP 状态")
            assertEquals(code, response.body?.code, "业务码")
            assertEquals(MediaType.APPLICATION_PROBLEM_JSON, response.headers.contentType)
            assertEquals(ProblemRegistry.problemDetail(code, lang), response.body?.detail, "detail 取码表目录文案")
            assertTrue(response.body?.debug.orEmpty().contains(debugFragment), "框架原始文案应落 debug: $debugFragment")
        }

        val headerParam = MethodParameter(FrameworkProbeController::class.java.getDeclaredMethod("header", String::class.java), 0)
        val cookieParam = MethodParameter(FrameworkProbeController::class.java.getDeclaredMethod("cookie", String::class.java), 0)

        assertProblem(
            bridge.handleNotAcceptable(HttpMediaTypeNotAcceptableException("/consent"), request),
            406, "not_acceptable", "consent",
        )
        // 状态色板（ErrorCodeSegmentGuardTest：REST 标准 R2 §八.4）与标准码表都没有 415，归 400
        assertProblem(
            bridge.handleMediaTypeNotSupported(HttpMediaTypeNotSupportedException("text/plain"), request),
            400, "bad_request", "text/plain",
        )
        assertProblem(
            bridge.handleRequestBinding(MissingRequestHeaderException("X-Req", headerParam), request),
            400, "param_missing", "X-Req",
        )
        assertProblem(
            bridge.handleRequestBinding(MissingRequestCookieException("sid", cookieParam), request),
            400, "param_missing", "sid",
        )
        assertProblem(
            bridge.handleRequestBinding(MissingPathVariableException("id", headerParam), request),
            400, "param_missing", "id",
        )
        assertProblem(
            // 该异常只有无参构造、不带原始文案
            bridge.handleAsyncTimeout(AsyncRequestTimeoutException(), request),
            503, "service_unavailable",
        )
    }

    /**
     * 桥接 advice 先于库出口被选中（`net.uiam` 包扫描序在 `tech.zhenbei.unilibs` 前）。
     * Spring 选 advice 的粒度是「第一个带任意匹配处理器的类」，不跨类比较 specificity：桥接一旦
     * 声明父类（ServletRequestBindingException / TypeMismatchException），就会遮蔽库出口对
     * MissingServletRequestParameterException / MethodArgumentTypeMismatchException 的专用处理器
     * ——码不变，但参数名从 `debug` 里消失。这里按真实顺序装配两个 advice，钉死库出口的
     * 专用处理器仍然生效；桥接自己负责的类（缺 Header）仍由桥接出。
     */
    @Test
    fun `library specific handlers keep owning missing parameter and type mismatch when the bridge comes first`() {
        UiamProblemCodes.registerAll()
        val mvc = MockMvcBuilders.standaloneSetup(FrameworkProbeController())
            .setControllerAdvice(bridge, UniExceptionControllerAdvice())
            .build()
        val mapper = JsonMapper.builder().build()

        fun call(path: String) = mvc.perform(get(path)).andReturn().response.let { response ->
            Triple(response.status, response.contentType, mapper.readTree(response.contentAsString))
        }

        val (missingStatus, missingType, missing) = call("/probe/param")
        assertEquals(400, missingStatus)
        assertTrue(missingType?.startsWith(MediaType.APPLICATION_PROBLEM_JSON_VALUE) == true, "content type: $missingType")
        assertEquals("param_missing", missing["code"].asText())
        assertEquals("missing parameter: foo", missing["debug"].asText())

        val (mismatchStatus, _, mismatch) = call("/probe/mismatch?id=abc")
        assertEquals(400, mismatchStatus)
        assertEquals("bad_request", mismatch["code"].asText())
        assertTrue(mismatch["debug"].asText().contains("id"), "参数名应进 debug: ${mismatch["debug"]}")

        val (headerStatus, _, header) = call("/probe/header")
        assertEquals(400, headerStatus)
        assertEquals("param_missing", header["code"].asText())
        assertTrue(header["debug"].asText().contains("X-Req"), "桥接负责的类原始文案进 debug: ${header["debug"]}")
    }

    /** 框架层参数绑定探针：只用于触发框架自己的异常类型。 */
    @RestController
    class FrameworkProbeController {
        @GetMapping("/probe/param")
        fun param(@RequestParam foo: String): String = "ok"

        @GetMapping("/probe/mismatch")
        fun mismatch(@RequestParam id: Long): String = "ok"

        @GetMapping("/probe/header")
        fun header(@RequestHeader("X-Req") value: String): String = "ok"

        @GetMapping("/probe/cookie")
        fun cookie(@CookieValue("sid") value: String): String = "ok"
    }
}
