package net.uiam.server.config

import jakarta.servlet.http.HttpServletRequest
import org.slf4j.LoggerFactory
import org.slf4j.MDC
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.security.access.AccessDeniedException
import org.springframework.web.HttpMediaTypeNotAcceptableException
import org.springframework.web.HttpMediaTypeNotSupportedException
import org.springframework.web.bind.MissingRequestCookieException
import org.springframework.web.bind.MissingRequestHeaderException
import org.springframework.web.bind.MissingPathVariableException
import org.springframework.web.bind.ServletRequestBindingException
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.context.request.async.AsyncRequestTimeoutException
import org.springframework.web.bind.annotation.RestControllerAdvice
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditResultEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.PermissionDeniedException
import net.uiam.core.exception.TenantMismatchException
import net.uiam.core.exception.UiamException
import tech.zhenbei.unilibs.rest.problem.Lang
import tech.zhenbei.unilibs.rest.problem.Problem
import tech.zhenbei.unilibs.rest.problem.ProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemRegistry
import tech.zhenbei.unilibs.rest.problem.negotiateLang
import java.time.Instant

/**
 * uiam 对 unilibs-rest 唯一错误出口的两点补充（R6 problem+json，2026-10-31）：
 *
 * 1. Spring Security 方法级 [AccessDeniedException] —— 库出口不覆盖该类型，
 *    不桥接会落入兜底 500（回归）。此处按标准码 `forbidden` 出 403。
 * 2. 框架层客户端错误（406 / Content-Type 不支持 / 缺 Header / Cookie / 路径变量 / 异步超时）——
 *    库出口同样没有覆盖（R10：`GET /consent` 缺 `Accept` 曾得 500）。逐类按语义出码；
 *    只声明库出口没有处理器的类，框架原始文案落 `debug` 不落 `detail`。
 * 3. [UiamException] 族 —— 按 `errorCode.problemCode` 出 problem+json（码表由
 *    [UiamProblemContractConfiguration] 装配期注册），并对租户安全类异常
 *    （TENANT_MISMATCH / TENANT_FILTER_VIOLATION）异步写 SECURITY 审计
 *    （P0 方案 S6，行为自 GlobalExceptionHandler 原样迁移）。
 *
 * 错误体形态与库出口 [tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice]
 * 完全一致（同一 Problem 信封/同一语言协商与 trace 约定），不构成第二错误契约。
 */
@RestControllerAdvice
class UiamProblemBridgeAdvice(
    /** 审计服务，用于记录安全违规事件（P0 S6）。ObjectProvider 避免强依赖。 */
    private val auditLogServiceProvider: ObjectProvider<IAuditLogService>,
) {

    private val logger = LoggerFactory.getLogger(UiamProblemBridgeAdvice::class.java)

    @ExceptionHandler(AccessDeniedException::class)
    fun handleAccessDenied(ex: AccessDeniedException, request: HttpServletRequest): ResponseEntity<Problem> {
        logger.warn("[handleAccessDenied] 403 - ${ex.message} [${request.requestURI}]")
        return respond(request, ProblemCodes.FORBIDDEN, detail = "权限不足")
    }

    @ExceptionHandler(PermissionDeniedException::class)
    fun handlePermissionDenied(ex: PermissionDeniedException, request: HttpServletRequest): ResponseEntity<Problem> {
        logger.warn("[handlePermissionDenied] 403 - ${ex.message} [${request.requestURI}]")
        return respond(request, ProblemCodes.FORBIDDEN, detail = ex.message?.takeIf { it.isNotBlank() } ?: "权限不足")
    }

    // —— 框架层客户端错误：库出口没有覆盖，落入兜底会变成 500 ——
    // R10：`GET /consent` 不带 `Accept: text/html` 抛 HttpMediaTypeNotAcceptableException，
    // 此前得到的是 500 `internal` 而不是 406。以下逐类按语义出码。
    // Content-Type 不支持按 REST 标准 §八 的状态色板归 400 `bad_request`（色板与标准码表都没有 415）。
    //
    // 这里只声明库出口没有处理器的类。Spring 选 advice 的粒度是「第一个带任意匹配处理器的类」，
    // 不跨类比较 specificity：本类扫描序在库出口之前，一旦声明父类（如 ServletRequestBindingException、
    // TypeMismatchException），就会遮蔽库出口对 MissingServletRequestParameterException /
    // MethodArgumentTypeMismatchException 的专用处理器（码相同，但参数名从 debug 里消失）。
    // 框架原始文案落 debug 不落 detail，与库出口同约定。

    @ExceptionHandler(HttpMediaTypeNotAcceptableException::class)
    fun handleNotAcceptable(ex: HttpMediaTypeNotAcceptableException, request: HttpServletRequest): ResponseEntity<Problem> =
        respond(request, ProblemCodes.NOT_ACCEPTABLE, debug = ex.message)

    @ExceptionHandler(HttpMediaTypeNotSupportedException::class)
    fun handleMediaTypeNotSupported(ex: HttpMediaTypeNotSupportedException, request: HttpServletRequest): ResponseEntity<Problem> =
        respond(request, ProblemCodes.BAD_REQUEST, debug = ex.message)

    /** 缺 Header / Cookie / 路径变量。缺查询参数由库出口的专用处理器负责，不在此声明父类。 */
    @ExceptionHandler(MissingRequestHeaderException::class, MissingRequestCookieException::class, MissingPathVariableException::class)
    fun handleRequestBinding(ex: ServletRequestBindingException, request: HttpServletRequest): ResponseEntity<Problem> =
        respond(request, ProblemCodes.PARAM_MISSING, debug = ex.message)

    @ExceptionHandler(AsyncRequestTimeoutException::class)
    fun handleAsyncTimeout(ex: AsyncRequestTimeoutException, request: HttpServletRequest): ResponseEntity<Problem> =
        respond(request, ProblemCodes.SERVICE_UNAVAILABLE, debug = ex.message)

    @ExceptionHandler(UiamException::class)
    fun handleUiamException(ex: UiamException, request: HttpServletRequest): ResponseEntity<Problem> {
        val code = ex.errorCode
        logger.warn("[handleUiamException] ${code.httpStatus} ${code.problemCode} - ${ex.message} [${request.requestURI}]")
        // 租户安全违规：异步落审计，便于事后追溯跨租户攻击企图
        auditTenantSafetyViolationIfApplicable(ex, request)
        return respond(request, code.problemCode, detail = ex.message)
    }

    /**
     * 若异常是租户安全类（mismatch / filter violation），异步写一条 SECURITY 审计。
     *
     * 审计写入失败不影响请求响应——记 error 日志后吞掉，避免审计故障引发二次故障。
     */
    private fun auditTenantSafetyViolationIfApplicable(ex: UiamException, request: HttpServletRequest) {
        val errorCode = ex.errorCode
        val isTenantSafety = errorCode == ErrorCodeEnum.TENANT_MISMATCH ||
            errorCode == ErrorCodeEnum.TENANT_FILTER_VIOLATION
        if (!isTenantSafety) return
        val auditService = auditLogServiceProvider.ifAvailable ?: return
        try {
            val action = when (errorCode) {
                ErrorCodeEnum.TENANT_MISMATCH -> AuditActionEnum.TENANT_MISMATCH
                else -> AuditActionEnum.TENANT_VIOLATION
            }
            val detail = when (ex) {
                is TenantMismatchException ->
                    "jwt_tenant=${ex.jwtTenantId}, declared_tenant=${ex.declaredTenantId}"
                is net.uiam.server.config.tenant.TenantFilterViolationException ->
                    "tables=${ex.tables.joinToString(",")}"
                else -> ex.message
            }
            val entity = AuditLogEntity(
                tenantCode = RequestContext.getTenantCode().ifBlank { null },
                auditType = AuditTypeEnum.SECURITY.code,
                action = action.code,
                module = "tenant-isolation",
                description = "租户隔离违规被拦截: $detail",
                userId = RequestContext.getUserId(),
                username = RequestContext.getUsername().ifBlank { null },
                requestUrl = request.requestURI,
                requestMethod = request.method,
                responseCode = errorCode.httpStatus,
                responseMessage = ex.message,
                clientIp = request.remoteAddr,
                userAgent = request.getHeader("User-Agent"),
                result = AuditResultEnum.FAILURE.code
            )
            auditService.saveAsync(entity)
        } catch (auditEx: Exception) {
            // 审计写入失败不应影响主流程；记 error 后吞掉
            logger.error("写入租户安全审计失败（已吞掉，不影响响应）", auditEx)
        }
    }

    /** 与库出口同款装配：语言协商 → 码表 → problem+json 信封 → 头回显。[debug] 收不翻译的原始技术文案。 */
    private fun respond(
        request: HttpServletRequest,
        code: String,
        detail: String? = null,
        debug: String? = null,
    ): ResponseEntity<Problem> {
        val lang: Lang = negotiateLang(request.getParameter("lang"), request.getHeader("Accept-Language"))
        val traceId = MDC.get("requestId")
        val status = HttpStatus.resolve(ProblemRegistry.statusForCode(code)) ?: HttpStatus.INTERNAL_SERVER_ERROR
        val body = Problem(
            type = ProblemRegistry.typeOf(code),
            title = ProblemRegistry.problemTitle(code, lang) ?: code,
            status = status.value(),
            detail = detail?.takeIf { it.isNotBlank() }
                ?: ProblemRegistry.problemDetail(code, lang)
                ?: code,
            instance = traceId?.let { "${request.requestURI}#$it" },
            code = code,
            timestamp = Instant.now(),
            traceId = traceId,
            debug = debug ?: "",
        )
        return ResponseEntity.status(status)
            .contentType(MediaType.APPLICATION_PROBLEM_JSON)
            .apply {
                traceId?.let { header("X-Trace-Id", it) }
                header("Content-Language", lang.wire)
            }
            .body(body)
    }
}
