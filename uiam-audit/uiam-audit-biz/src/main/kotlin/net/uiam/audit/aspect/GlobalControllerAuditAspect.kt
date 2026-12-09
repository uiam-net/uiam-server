package net.uiam.audit.aspect

import net.uiam.audit.annotation.AuditIgnore
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.*
import net.uiam.audit.service.AuditIdentifierResolver
import net.uiam.audit.service.AuditSubjectResolver
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.context.UserContext
import tech.zhenbei.unilibs.rest.pagination.PageResult
import org.aspectj.lang.ProceedingJoinPoint
import org.aspectj.lang.annotation.Around
import org.aspectj.lang.annotation.Aspect
import org.aspectj.lang.reflect.MethodSignature
import org.slf4j.LoggerFactory
import org.springframework.core.annotation.Order
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.stereotype.Component
import org.springframework.web.bind.annotation.*
import tools.jackson.databind.ObjectMapper
import jakarta.servlet.http.HttpServletRequest

/**
 * 全局控制器审计切面
 *
 * 自动拦截所有 Controller 方法，根据类名、方法名、HTTP 方法自动推断审计信息：
 * - 根据 Controller 类名推断模块名
 * - 根据 HTTP 方法推断操作类型（GET=查询, POST=创建, PUT=更新, DELETE=删除）
 * - 根据方法名推断描述（如 createTenant -> "创建租户"）
 *
 * 排除规则：
 * - 使用 @Audited 注解的方法（显式审计优先，避免同一操作双写）
 * - 使用 @AuditIgnore 注解的方法/类
 * - 返回类型为 PageResult 的查询方法（查询量太大，不记录）
 * - get/getXxx 方法（查询操作）
 *
 * 凭证/密钥类写操作（方法名含 secret/key/credential）按 SECURITY + HIGH 记录。
 *
 * @author UIAM Team
 */
@Aspect
@Component
@Order(90)  // 比 @Audited 注解的切面先执行（被 @Audited 标注的方法在此直接跳过）
open class GlobalControllerAuditAspect(
    private val auditLogService: IAuditLogService,
    private val identifierResolver: AuditIdentifierResolver,
    @Qualifier("internalJsonMapper")
    private val objectMapper: ObjectMapper,
    private val subjectResolver: AuditSubjectResolver
) {

    private val logger = LoggerFactory.getLogger(GlobalControllerAuditAspect::class.java)

    /** 方法名命中即视为凭证/密钥类操作（SECURITY + HIGH） */
    private val credentialKeywords = listOf("secret", "key", "credential", "jwks")

    /**
     * 参数名/绑定名命中即视为敏感参数（凭据类）：绝不作为 ID 提取进
     * description / targetId —— 兜底推断无法区分「这是 ID 还是密钥」，
     * 一律不取（Anti-Goal §7.3 凭据零泄漏：X-Introspect-Token 等
     * `@RequestHeader` 共享密钥曾被拼接进 `sys_logs.description`）。
     */
    private val sensitiveParamPattern = Regex(
        "(?i)(token|secret|password|passwd|credential|api[_-]?key|authorization|bearer|jwt|sign)"
    )

    /**
     * 拦截所有 Controller 方法
     */
    @Around("@within(org.springframework.web.bind.annotation.RestController) || @within(org.springframework.stereotype.Controller)")
    open fun aroundController(joinPoint: ProceedingJoinPoint): Any? {
        val method = (joinPoint.signature as MethodSignature).method
        val controllerClass = joinPoint.target.javaClass

        logger.debug("🔍 [Audit Aspect] Checking controller method: {}.{}",
            controllerClass.simpleName, method.name)

        // 显式 @Audited 优先：本兜底切面跳过，交给 AuditLogAspect 记录（不双写）
        if (method.isAnnotationPresent(Audited::class.java)) {
            logger.debug("⏭️  [Audit Aspect] Skipped due to @Audited: {}.{}",
                controllerClass.simpleName, method.name)
            return joinPoint.proceed()
        }

        // 检查是否有 @AuditIgnore 注解
        if (method.isAnnotationPresent(AuditIgnore::class.java) ||
            controllerClass.isAnnotationPresent(AuditIgnore::class.java)) {
            logger.debug("⏭️  [Audit Aspect] Skipped due to @AuditIgnore: {}.{}",
                controllerClass.simpleName, method.name)
            return joinPoint.proceed()
        }

        // 检查是否是查询方法（不记录）
        if (isQueryMethod(joinPoint, method)) {
            logger.debug("⏭️  [Audit Aspect] Skipped query method: {}.{}",
                controllerClass.simpleName, method.name)
            return joinPoint.proceed()
        }

        logger.debug("✅ [Audit Aspect] AUDIT TRIGGERED for: {}.{}",
            controllerClass.simpleName, method.name)

        val startTime = System.currentTimeMillis()
        var result: Any? = null
        var exception: Throwable? = null

        try {
            result = joinPoint.proceed()
            return result
        } catch (e: Throwable) {
            exception = e
            throw e
        } finally {
            try {
                recordAuditLog(joinPoint, method, controllerClass, result, exception, startTime)
            } catch (e: Exception) {
                logger.error("❌ [Audit Aspect] Failed to record audit log for {}.{}",
                    controllerClass.simpleName, method.name, e)
            }
        }
    }

    /**
     * 判断是否是查询方法（不记录审计日志）
     */
    private fun isQueryMethod(joinPoint: ProceedingJoinPoint, method: java.lang.reflect.Method): Boolean {
        val methodName = method.name
        val className = joinPoint.target.javaClass.simpleName

        // 返回类型是 PageResult（分页查询）
        if (PageResult::class.java.isAssignableFrom(method.returnType)) {
            logger.debug("🔍 [isQueryMethod] {}.{} returns PageResult → query method", className, methodName)
            return true
        }

        // 方法名以 get、list、find、count、check 开头
        val methodNameLower = methodName.lowercase()
        if (methodNameLower.startsWith("get") ||
            methodNameLower.startsWith("list") ||
            methodNameLower.startsWith("find") ||
            methodNameLower.startsWith("count") ||
            methodNameLower.startsWith("check") ||
            methodNameLower.startsWith("is") ||
            methodNameLower.startsWith("has")) {
            logger.debug("🔍 [isQueryMethod] {}.{} name starts with query prefix → query method", className, methodName)
            return true
        }

        // HTTP GET 方法
        val getMapping = method.getAnnotation(GetMapping::class.java)
        if (getMapping != null) {
            logger.debug("🔍 [isQueryMethod] {}.{} has @GetMapping → query method",
                className, methodName)
            return true
        }

        logger.debug("🔍 [isQueryMethod] {}.{} → NOT a query method", className, methodName)
        return false
    }

    /**
     * 记录审计日志
     */
    private fun recordAuditLog(
        joinPoint: ProceedingJoinPoint,
        method: java.lang.reflect.Method,
        controllerClass: Class<*>,
        result: Any?,
        exception: Throwable?,
        startTime: Long
    ) {
        val duration = System.currentTimeMillis() - startTime
        val currentUser = UserContext.get()
        val request = getHttpServletRequest()

        logger.debug("📝 [Record Audit] UserContext: tenantCode={}, userId={}, username={}",
            currentUser?.tenantCode, currentUser?.userId, currentUser?.username)

        // 凭证/密钥类操作（resetSecret/rotateJwks 等）按 SECURITY 高敏记录，其余按 HTTP 动词推断
        val isCredentialOperation = credentialKeywords.any { method.name.lowercase().contains(it) }
        val httpMethod = getHttpMethod(method)
        val action = when {
            httpMethod == "DELETE" -> AuditActionEnum.DELETE
            // POST 形式的凭证操作（reset-secret）语义是"替换"，不是"创建"
            isCredentialOperation -> AuditActionEnum.UPDATE
            httpMethod == "POST" -> AuditActionEnum.CREATE
            httpMethod == "PUT" || httpMethod == "PATCH" -> AuditActionEnum.UPDATE
            else -> AuditActionEnum.UPDATE
        }

        // 根据 Controller 类名推断模块名
        val moduleName = inferModuleName(controllerClass)

        // 根据方法名生成描述
        val description = inferDescription(method, action, joinPoint.args)

        // 从返回值中提取 targetId
        val targetType = extractTargetType(controllerClass)
        val targetId = extractTargetId(result, method, joinPoint.args)

        logger.debug("📝 [Record Audit] module={}, action={}, description={}",
            moduleName, action, description)

        // 双主体：JWT 优先（机器/委托 token 的 claims 比 UserContext 完整），回退 UserContext
        val subject = subjectResolver.resolve()

        val auditLog = AuditLogEntity(
            tenantCode = currentUser?.tenantCode,
            auditType = if (isCredentialOperation) AuditTypeEnum.SECURITY.code else AuditTypeEnum.DATA.code,
            action = action.code,
            module = moduleName,
            description = description,
            userId = subject?.actorMembershipId ?: currentUser?.userId,
            username = subject?.actorName ?: currentUser?.username,
            realName = subject?.actorName ?: currentUser?.username,
            subjectType = subject?.subjectType,
            onBehalfOfId = subject?.onBehalfOfId,
            onBehalfOfName = subject?.onBehalfOfName,
            actChain = subject?.actChainJson,
            targetType = targetType,
            targetId = identifierResolver.resolveTargetInternalId(targetType, targetId),
            targetName = extractTargetName(result, joinPoint.args),
            requestUrl = request?.requestURI,
            requestMethod = request?.method,
            requestParams = null,  // 不记录参数，避免敏感信息
            requestBody = null,    // 不记录请求体（兜底推断无法可靠脱敏；显式 @Audited 端点可选择性开启）
            clientIp = getClientIp(request),
            userAgent = request?.getHeader("User-Agent"),
            result = if (exception == null) AuditResultEnum.SUCCESS.code else AuditResultEnum.FAILURE.code,
            errorMessage = exception?.message,
            duration = duration,
            riskLevel = inferRiskLevel(action, controllerClass, isCredentialOperation),
            traceId = request?.getHeader("X-Trace-Id")
        )

        logger.debug("💾 [Record Audit] Calling saveAsync with auditLog: {}", auditLog)
        auditLogService.saveAsync(auditLog)
    }

    /**
     * 获取 HTTP 方法
     */
    private fun getHttpMethod(method: java.lang.reflect.Method): String {
        return when {
            method.getAnnotation(GetMapping::class.java) != null -> "GET"
            method.getAnnotation(PostMapping::class.java) != null -> "POST"
            method.getAnnotation(PutMapping::class.java) != null -> "PUT"
            method.getAnnotation(DeleteMapping::class.java) != null -> "DELETE"
            method.getAnnotation(PatchMapping::class.java) != null -> "PATCH"
            else -> "UNKNOWN"
        }
    }

    /**
     * 根据 Controller 类名推断模块名
     */
    private fun inferModuleName(controllerClass: Class<*>): String {
        val className = controllerClass.simpleName

        return when {
            className.contains("Tenant") -> "租户管理"
            className.contains("Space") -> "空间管理"
            className.contains("User") -> "用户管理"
            className.contains("Role") -> "角色管理"
            className.contains("Permission") -> "权限管理"
            // OAuth2ManagementController 是应用管理控制器（命名不含 Application）
            className.contains("OAuth2Management") || className.contains("Application") -> "应用管理"
            className.contains("Security") -> "安全设置"
            className.contains("Session") -> "会话管理"
            className.contains("MetadataTaxonomy") -> "字典词条"
            className.contains("Attribute") -> "扩展属性"
            className.contains("Config") -> "配置管理"
            className.contains("Dashboard") -> "仪表盘"
            className.contains("Quota") -> "配额管理"
            else -> className.replace("Controller", "")
        }
    }

    /**
     * 根据方法名生成描述
     */
    private fun inferDescription(method: java.lang.reflect.Method, action: AuditActionEnum, args: Array<Any?>): String {
        val methodName = method.name
        val actionText = when (action) {
            AuditActionEnum.CREATE -> "创建"
            AuditActionEnum.UPDATE -> "更新"
            AuditActionEnum.DELETE -> "删除"
            AuditActionEnum.BATCH_DELETE -> "批量删除"
            AuditActionEnum.BATCH_UPDATE -> "批量更新"
            else -> "操作"
        }

        // 提取方法名中的实体类型
        val entity = when {
            methodName.contains("Tenant", ignoreCase = true) -> "租户"
            methodName.contains("Space", ignoreCase = true) -> "空间"
            methodName.contains("User", ignoreCase = true) -> "用户"
            methodName.contains("Role", ignoreCase = true) -> "角色"
            methodName.contains("Permission", ignoreCase = true) -> "权限"
            methodName.contains("Application") || methodName.contains("App") -> "应用"
            methodName.contains("Security") -> "安全设置"
            methodName.contains("Session") -> "会话"
            methodName.contains("Settings") -> "设置"
            methodName.contains("Config") -> "配置"
            methodName.contains("Quota") -> "配额"
            else -> ""
        }

        val baseDesc = if (entity.isNotEmpty()) {
            "$actionText$entity"
        } else {
            "$actionText${methodName.removePrefix("create").removePrefix("update").removePrefix("delete").removePrefix("batch")}"
        }

        // 尝试从参数中提取 ID
        val idInfo = extractIdFromArgs(method, args)
        return if (idInfo != null) "$baseDesc (ID: $idInfo)" else baseDesc
    }

    /**
     * 从参数中提取 ID（跳过敏感参数：凭据类名字与 @RequestHeader 字符串）。
     * ID 的合法来源是 @PathVariable 字符串/数字与请求体 Map 的 id 键；
     * header 字符串天然不是路径 ID，一律不取。
     */
    private fun extractIdFromArgs(method: java.lang.reflect.Method, args: Array<Any?>): String? {
        val parameterAnnotations = method.parameterAnnotations
        val parameterNames = method.parameters.map { it.name }
        for (index in args.indices) {
            if (isSensitiveParam(parameterAnnotations.getOrNull(index), parameterNames.getOrNull(index))) continue
            val arg = args[index]
            when {
                arg is String && arg.length <= 32 -> return arg
                arg is Number -> return arg.toString()
                arg is Map<*, *> -> {
                    val id = arg["id"] ?: arg["userId"] ?: arg["spaceId"] ?: arg["tenantId"]
                    if (id != null) return id.toString()
                }
            }
        }
        return null
    }

    /**
     * 判定参数是否敏感（不可作为 ID 提取）：
     * 1. Kotlin 参数名（-java-parameters 编译）命中敏感词（callerToken/refreshToken 等）；
     * 2. 绑定注解的声明名命中敏感词（@RequestParam("refresh_token")、@RequestHeader("X-Introspect-Token")）；
     * 3. @RequestHeader 标注的 String 参数整体不取（header 是凭据/元信息通道，不是路径 ID）。
     */
    private fun isSensitiveParam(paramAnnotations: Array<Annotation>?, paramName: String?): Boolean {
        if (!paramName.isNullOrBlank() && sensitiveParamPattern.containsMatchIn(paramName)) {
            return true
        }
        for (ann in paramAnnotations.orEmpty()) {
            when (ann) {
                is RequestHeader -> return true
                is RequestParam -> {
                    val declared = sequenceOf(ann.value, ann.name, paramName)
                        .firstOrNull { !it.isNullOrBlank() }
                    if (declared != null && sensitiveParamPattern.containsMatchIn(declared)) {
                        return true
                    }
                }
                is PathVariable -> {
                    val declared = sequenceOf(ann.value, ann.name, paramName)
                        .firstOrNull { !it.isNullOrBlank() }
                    if (declared != null && sensitiveParamPattern.containsMatchIn(declared)) {
                        return true
                    }
                }
            }
        }
        return false
    }

    /**
     * 从返回值中提取 targetId
     */
    private fun extractTargetId(result: Any?, method: java.lang.reflect.Method, args: Array<Any?>): String? {
        // 从参数中提取 @PathVariable 的 ID（敏感参数已由 extractIdFromArgs 过滤）
        val pathVarId = extractIdFromArgs(method, args)
        if (pathVarId != null) return pathVarId

        // 从返回值中提取
        if (result != null) {
            if (result is Map<*, *>) {
                return result["id"]?.toString()
                    ?: result["userId"]?.toString()
                    ?: result["spaceId"]?.toString()
                    ?: result["tenantId"]?.toString()
            }
        }

        return null
    }

    /**
     * 提取目标类型
     */
    private fun extractTargetType(controllerClass: Class<*>): String {
        val className = controllerClass.simpleName
        return when {
            className.contains("Tenant") -> "Tenant"
            className.contains("Space") -> "Space"
            className.contains("User") -> "User"
            className.contains("Role") -> "Role"
            className.contains("Permission") -> "Permission"
            className.contains("OAuth2Management") || className.contains("Application") || className.contains("App") ->
                "Application"
            else -> className.replace("Controller", "")
        }
    }

    /**
     * 提取目标名称
     */
    private fun extractTargetName(result: Any?, args: Array<Any?>): String? {
        if (result != null) {
            if (result is Map<*, *>) {
                return result["name"]?.toString()
                    ?: result["username"]?.toString()
                    ?: result["code"]?.toString()
            }
        }
        return null
    }

    /**
     * 推断风险等级
     */
    private fun inferRiskLevel(
        action: AuditActionEnum,
        controllerClass: Class<*>,
        isCredentialOperation: Boolean = false
    ): String {
        val className = controllerClass.simpleName

        return when {
            // 凭证/密钥类操作（reset-secret、rotate-key 等）恒为高敏
            isCredentialOperation -> RiskLevelEnum.HIGH.code

            // 删除操作风险高
            action == AuditActionEnum.DELETE || action == AuditActionEnum.BATCH_DELETE -> RiskLevelEnum.HIGH.code

            // 安全设置、权限管理风险高
            className.contains("Security") || className.contains("Permission") || className.contains("Role") ->
                RiskLevelEnum.HIGH.code

            // 创建、更新操作中等风险
            action == AuditActionEnum.CREATE || action == AuditActionEnum.UPDATE ||
            action == AuditActionEnum.BATCH_UPDATE -> RiskLevelEnum.MEDIUM.code

            else -> RiskLevelEnum.LOW.code
        }
    }

    private fun getHttpServletRequest(): HttpServletRequest? {
        return try {
            val requestAttributes = org.springframework.web.context.request.RequestContextHolder.getRequestAttributes()
            (requestAttributes as? org.springframework.web.context.request.ServletRequestAttributes)?.request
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
