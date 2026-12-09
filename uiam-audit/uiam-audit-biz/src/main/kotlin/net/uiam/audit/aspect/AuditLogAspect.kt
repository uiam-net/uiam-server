package net.uiam.audit.aspect

import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditResultEnum
import net.uiam.audit.service.AuditIdentifierResolver
import net.uiam.audit.service.AuditSubjectResolver
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.context.UserContext
import org.aspectj.lang.ProceedingJoinPoint
import org.aspectj.lang.annotation.Around
import org.aspectj.lang.annotation.Aspect
import org.aspectj.lang.reflect.MethodSignature
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.core.annotation.Order
import org.springframework.expression.spel.standard.SpelExpressionParser
import org.springframework.expression.spel.support.StandardEvaluationContext
import org.springframework.stereotype.Component
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import tools.jackson.databind.ObjectMapper
import jakarta.servlet.http.HttpServletRequest

/**
 * 审计日志切面
 *
 * 自动拦截带有 @Audited 注解的方法，记录审计日志
 *
 * @author UIAM Team
 */
@Aspect
@Component
@Order(100)
open class AuditLogAspect(
    @Qualifier("auditLogServiceImpl")
    private val auditLogService: IAuditLogService,
    private val identifierResolver: AuditIdentifierResolver,
    @Qualifier("internalJsonMapper")
    private val objectMapper: ObjectMapper,
    private val subjectResolver: AuditSubjectResolver
) {

    private val logger = LoggerFactory.getLogger(AuditLogAspect::class.java)
    private val spelParser = SpelExpressionParser()

    @Around("@annotation(audited)")
    open fun around(joinPoint: ProceedingJoinPoint, audited: Audited): Any? {
        val startTime = System.currentTimeMillis()
        var result: Any? = null
        var exception: Throwable? = null

        logger.info("🎯 [AuditLogAspect] Triggered by @Audited: method={}, module={}, action={}",
            joinPoint.signature.toShortString(), audited.module, audited.action)

        try {
            result = joinPoint.proceed()
            return result
        } catch (e: Throwable) {
            exception = e
            throw e
        } finally {
            try {
                recordAuditLog(joinPoint, audited, result, exception, startTime)
            } catch (e: Exception) {
                logger.error("❌ [AuditLogAspect] Failed to record audit log", e)
            }
        }
    }

    private fun recordAuditLog(
        joinPoint: ProceedingJoinPoint,
        audited: Audited,
        result: Any?,
        exception: Throwable?,
        startTime: Long
    ) {
        val duration = System.currentTimeMillis() - startTime
        val currentUser = UserContext.get()
        val request = getHttpServletRequest()

        logger.info("📝 [AuditLogAspect] UserContext: tenantCode={}, userId={}, username={}",
            currentUser?.tenantCode, currentUser?.userId, currentUser?.username)

        val targetType = audited.targetType.ifEmpty { null }
        val targetIdentifier = parseSpelExpression(audited.targetId, joinPoint, result)

        // 双主体：JWT 优先（机器/委托 token 的 claims 比 UserContext 完整），回退 UserContext
        val subject = subjectResolver.resolve()

        val auditLog = AuditLogEntity(
            tenantCode = currentUser?.tenantCode,
            auditType = audited.type.code,
            action = audited.action.code,
            module = audited.module,
            description = parseSpelExpression(audited.description, joinPoint, result),
            userId = subject?.actorMembershipId ?: currentUser?.userId,
            username = subject?.actorName ?: currentUser?.username,
            realName = subject?.actorName ?: currentUser?.username, // TODO: Add realName to UserContext
            subjectType = subject?.subjectType,
            onBehalfOfId = subject?.onBehalfOfId,
            onBehalfOfName = subject?.onBehalfOfName,
            actChain = subject?.actChainJson,
            targetType = targetType,
            targetId = identifierResolver.resolveTargetInternalId(targetType, targetIdentifier),
            targetName = parseSpelExpression(audited.targetName, joinPoint, result),
            requestUrl = request?.requestURI,
            requestMethod = request?.method,
            requestParams = if (audited.recordParams) serializeParams(request) else null,
            requestBody = if (audited.recordBody) serializeArgs(joinPoint, audited.sensitiveFields) else null,
            clientIp = getClientIp(request),
            userAgent = request?.getHeader("User-Agent"),
            result = if (exception == null) AuditResultEnum.SUCCESS.code else AuditResultEnum.FAILURE.code,
            errorMessage = exception?.message,
            duration = duration,
            riskLevel = audited.riskLevel.code,
            traceId = request?.getHeader("X-Trace-Id")
        )

        logger.info("💾 [AuditLogAspect] Calling saveAsync with auditLog: {}", auditLog)
        auditLogService.saveAsync(auditLog)
        logger.info("✅ [AuditLogAspect] saveAsync called successfully")
    }

    private fun parseSpelExpression(expression: String, joinPoint: ProceedingJoinPoint, result: Any?): String? {
        if (expression.isBlank()) return null
        if (!expression.contains("#")) return expression

        return try {
            val context = StandardEvaluationContext()
            val signature = joinPoint.signature as MethodSignature
            val paramNames = signature.parameterNames
            val args = joinPoint.args

            paramNames.forEachIndexed { index, name ->
                context.setVariable(name, args[index])
            }
            context.setVariable("result", result)

            spelParser.parseExpression(expression).getValue(context, String::class.java)
        } catch (e: Exception) {
            logger.warn("Failed to parse SpEL expression: $expression", e)
            expression
        }
    }

    private fun serializeParams(request: HttpServletRequest?): String? {
        if (request == null) return null
        return try {
            val params = request.parameterMap.mapValues { it.value.toList() }
            if (params.isEmpty()) null else objectMapper.writeValueAsString(params)
        } catch (e: Exception) {
            null
        }
    }

    private fun serializeArgs(joinPoint: ProceedingJoinPoint, sensitiveFields: Array<String>): String? {
        return try {
            val args = joinPoint.args.filterNotNull()
            if (args.isEmpty()) return null

            val json = objectMapper.writeValueAsString(args)
            maskSensitiveFields(json, sensitiveFields)
        } catch (e: Exception) {
            null
        }
    }

    private fun maskSensitiveFields(json: String, sensitiveFields: Array<String>): String {
        var masked = json
        sensitiveFields.forEach { field ->
            val regex = """"$field"\s*:\s*"[^"]*"""".toRegex()
            masked = masked.replace(regex, """"$field":"***"""")
        }
        return masked
    }

    private fun getHttpServletRequest(): HttpServletRequest? {
        return try {
            (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request
        } catch (e: Exception) {
            null
        }
    }

    private fun getClientIp(request: HttpServletRequest?): String? {
        if (request == null) return null

        val headers = listOf(
            "X-Forwarded-For",
            "X-Real-IP",
            "Proxy-Client-IP",
            "WL-Proxy-Client-IP"
        )

        for (header in headers) {
            val ip = request.getHeader(header)
            if (!ip.isNullOrBlank() && !"unknown".equals(ip, ignoreCase = true)) {
                return ip.split(",")[0].trim()
            }
        }

        return request.remoteAddr
    }
}
