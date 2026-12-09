package net.uiam.server.security.filter

import net.uiam.core.config.EmbeddedModeProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.service.system.ITenantResolverService
import net.uiam.core.service.user.ISpaceService
import org.slf4j.LoggerFactory
import org.springframework.core.Ordered
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.core.annotation.Order
import org.springframework.http.HttpHeaders
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.businessProblem
import net.uiam.core.web.MvcExceptionDelegate
import org.springframework.web.cors.CorsConfigurationSource
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse

/**
 * 租户解析过滤器
 *
 * 功能：
 * - 多层级租户识别（Header > 参数 > 域名 > 子域名；无 Cookie 识别）
 * - 设置租户上下文
 * - 验证租户有效性
 * - 返回友好的错误信息
 *
 * CORS 收口（2026-10-03 P0）：本过滤器运行在安全链之前，此前对所有响应硬编码
 * `Allow-Origin: *` + `Allow-Credentials: true`，等于任意站点可携带凭据跨域读响应，
 * 且覆盖了 SecurityConfig 基于白名单的 CorsProperties 方案。现在过滤器只在**自己直出的
 * 错误响应**上按共享 corsConfigurationSource 的白名单回显 origin；业务响应的 CORS
 * 一律交还 Spring Security 的 CorsFilter。
 *
 * 错误契约（R8）：无法识别租户 / 租户无效 / 系统租户缺失不再手写 `{error, message}` 响应体，
 * 而是交给 MVC 异常解析器（统一错误出口，见 [MvcExceptionDelegate]），状态码不变。
 *
 * @author UIAM Team
 * @since 2026-02-10
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
class TenantResolverFilter(
    private val tenantResolverService: ITenantResolverService,
    private val spaceService: ISpaceService,
    private val corsConfigurationSource: CorsConfigurationSource,
    /** 统一错误出口的委托对象（MVC 解析器按 bean 名注入）；缺席时只写状态码 */
    @param:Qualifier("handlerExceptionResolver")
    private val exceptionResolvers: ObjectProvider<HandlerExceptionResolver>? = null,
    // 嵌入式单租户配置：Spring 注入真实 bean；缺省值（关闭态）供既有单测兼容
    private val embeddedProperties: EmbeddedModeProperties = EmbeddedModeProperties(),
) : OncePerRequestFilter() {

    private val logger = LoggerFactory.getLogger(TenantResolverFilter::class.java)

    private data class CachedEmbeddedTenant(
        val internalId: Long,
        val code: String,
        val uuid: String?,
    )

    // 嵌入式单租户解析缓存：仅缓存成功结果，启动期未就绪（null）不缓存以便后续请求重试
    @Volatile
    private var cachedEmbeddedTenant: CachedEmbeddedTenant? = null

    companion object {
        // 保留的子域名，不用于租户识别
        private val RESERVED_SUBDOMAINS = setOf(
            "www", "admin", "console", "api", "app", "portal", "dev", "test",
            "staging", "demo", "docs", "help", "support", "blog"
        )

        // 不需要租户验证的路径
        private val EXCLUDE_PATHS = setOf(
            // Swagger UI 和 API 文档
            "/swagger",
            "/swagger/",
            "/swagger-ui",
            "/swagger-ui.html",
            "/swagger-ui/**",
            "/swagger-resources",
            "/v3/api-docs",
            "/v3/api-docs/**",
            "/webjars",
            "/webjars/**",

            // 公开认证端点（租户信息在请求体中）
            "/v1/auth/**",  // 认证相关接口
            "/v1/login",
            "/v1/register",
            "/v1/invite/**",
            "/v1/refresh",
            "/v1/password/**",
            "/v1/captcha/**",
            "/v1/sessions/**",
            "/v1/miniprogram/**",
            "/v1/authn/passkey/**",
            // RC-1（task-15 修复轮 1）豁免面显式化：flow 执行面 /v1/authn 前缀此前仅被
            // 下方 /v1/auth/** 的 startsWith 前缀误匹配覆盖（"authn".startsWith 语义），
            // 行为生效但属偶然；显式声明同一豁免语义，不改变现状
            "/v1/authn/**",
            "/oauth2/**",  // OAuth2 授权端点
            // 2026-09-17：AS 实际端点前缀是 /oidc（AuthorizationServerSettings），非 /oauth2。
            // 标准 RP（discovery 驱动的 JWKS 拉取、token 端点 client 认证）不会携带租户头；
            // AS 端点的租户语义由 client 级守卫执行（TenantAwareProviderDecorator +
            // RegisteredClient 的 tenant stash），此处必须豁免（否则 missing_tenant 400）
            "/oidc/**",
            // 2026-09-17：标准 discovery 元数据路径（SAS 默认的
            // /.well-known/openid-configuration 等）——Spring Boot resourceserver 的
            // issuer-uri 自动装配、通用 OIDC 客户端库均按标准路径拉取，不带租户头；
            // 自定义路径 /v1/oidc/** 已豁免，标准路径同语义
            "/.well-known/**",

            // 用户相关接口（从 JWT Token 中解析租户信息）
            "/v1/user/**",  // 当前用户相关接口，不需要显式租户参数

            // legacy ERP sidecar bridge 运行面（Task 12 E2E 实证修复）：Sidecar 只持有专属
            // M2M client_credentials JWT——租户语义在 JWT `tenant_id` claim 里（由
            // SpaceContextFilter 按 JWT 解析，与 /v1/user/**、/admv1/** 同模式），且每个
            // 运行面方法第一行 BridgeSourceGuard.requireBound 都会 fail-closed 强绑定
            // 「JWT client_id ↔ 源的 sidecar 应用 + JWT tenant_id ↔ 源租户」。
            // 不豁免则 Sidecar 的 manifest/同步/回执/隧道握手全部 400 missing_tenant，
            // 桥接运行面不可用；代理面 /proxy-invoke 调用方是租户用户 JWT，同理豁免。
            "/v1/bridge/**",

            // PAT introspect：sk- 本身即携带归属信息（响应内含 tenantCode），
            // 机器调用方（上游机器调用方）不便于强制域名/租户头
            "/v1/api-keys/**",

            // 仅携带 Bearer JWT 的代理/网关/授权/MCP 端点（由 SpaceContextFilter 按 JWT 提取租户）
            // 与 3LO 浏览器回调端点（浏览器重定向不带租户头，由 state 绑定租户）
            "/v1/broker/**",
            "/v1/agents/**",
            "/v1/decisions",
            "/v1/authz/**",
            "/mcp/**",
            "/v1/outbound-oauth/callback",

            // UTIS v1 工具提供方运行面（Task 6）：调用方是提供方自身的 PEP M2M 凭证，
            // 租户语义由已验签 JWT 的 tenant_id claim 恢复（SpaceContextFilter 同源，
            // RuntimeToolProviderController 经 ToolProviderCallerGuard.requireTenantId
            // 直接读 claim），且每个运行面方法第一行 requirePolicy fail-closed 强校验
            // 「JWT client_id ↔ tool_pep_policy.enabled + 能力开关」。不豁免则 PEP 的
            // 清单同步全部 400 missing_tenant。照 /v1/bridge/** 注释样式。
            "/v1/tool-providers/**",

            // 社交登录连接器（登录页无 JWT 时需要访问）
            "/v1/connectors/**",

            // 管理接口（通过 Spring Security + JWT 解析租户）
            "/admv1/**",    // 租户管理 API（RequestContextFilter 从 JWT 提取租户）

            // 全局 OIDC/OAuth2 端点
            "/v1/oidc/**",

            // 系统初始化接口（必须在租户创建之前可访问）
            "/sysv1/system/**",

            // 公开端点（无需租户上下文）
            "/v1/public/**",

            // 公开端点
            "/favicon.ico",
            "/actuator",
            "/actuator/**",
            "/health",
            "/error"
        )

        // 错误文案（走统一错误出口，状态码见各 ErrorCodeEnum）
        private const val MESSAGE_MISSING_TENANT = "无法识别租户标识，请通过域名、Header或参数指定租户"
        private const val MESSAGE_INVALID_TENANT = "租户不存在或已禁用"
        private const val MESSAGE_EMBEDDED_SYSV1_DISABLED = "当前嵌入式单租户部署未开放平台接口"
        private const val MESSAGE_EMBEDDED_TENANT_NOT_READY = "内置租户尚未就绪"
        private const val MESSAGE_EMBEDDED_FOREIGN_TENANT = "嵌入式单租户模式拒绝访问其他租户"
    }

    /**
     * 排除不需要租户验证的路径
     */
    public override fun shouldNotFilter(request: HttpServletRequest): Boolean {
        val path = request.requestURI

        // 排除 OPTIONS 请求（CORS preflight 不携带自定义 headers）
        if ("OPTIONS".equals(request.method, ignoreCase = true)) {
            logger.debug("跳过 OPTIONS 请求的租户验证 - Path: $path")
            return true
        }

        // 嵌入式单租户模式：封堵所有 /sysv1（含 EXCLUDE_PATHS 中的 /sysv1/system），仅放行 /sysv1/health
        if (embeddedProperties.enabled && isSysv1Path(path)) {
            return isSysv1HealthPath(path)
        }

        // 精确匹配或前缀匹配
        return EXCLUDE_PATHS.any { excludePath ->
            when {
                excludePath.endsWith("/**") -> {
                    val basePath = excludePath.removeSuffix("/**")
                    path.startsWith(basePath)
                }

                excludePath.endsWith("/*") -> {
                    val basePath = excludePath.removeSuffix("/*")
                    path.startsWith(basePath)
                }

                excludePath.endsWith("**") -> {
                    val basePath = excludePath.removeSuffix("**")
                    path.startsWith(basePath)
                }

                else -> path == excludePath || path.startsWith("$excludePath/")
            }
        }
    }

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain
    ) {
        val path = request.requestURI

        logger.debug("=== TenantResolverFilter.doFilterInternal ===")
        logger.debug("  Path: $path")
        logger.debug("  Method: ${request.method}")

        if (embeddedProperties.enabled) {
            doEmbeddedFilterInternal(request, response, filterChain, path)
            return
        }

        // 系统管理接口：自动使用系统租户
        if (path.startsWith("/sysv1/")) {
            val systemTenant = tenantResolverService.getTenantByCode("system")
            if (systemTenant == null) {
                logger.error("系统租户不存在，请先创建代码为 'system' 的租户")
                sendErrorResponse(request, response, ErrorCodeEnum.SYSTEM_ERROR, "系统租户不存在，请先创建代码为 'system' 的租户")
                return
            }
            RequestContext.setTenantCode(systemTenant.code ?: "")
            // S4 修复：此前 /sysv1 路径只 set tenantCode，未 set tenantId。
            // 导致后续 RequestContext.requireTenantId() 抛异常，VisitListener 也无法
            // 正确判定 bypass。补上 internalId（system tenant 的内部 ID）。
            systemTenant.internalId?.let { RequestContext.setTenantId(it) }
            logger.debug("系统接口自动使用系统租户 - TenantUuid: ${systemTenant.id}, TenantCode: ${systemTenant.code}, TenantInternalId: ${systemTenant.internalId}")
            try {
                filterChain.doFilter(request, response)
            } finally {
                RequestContext.clear()
            }
            return
        }

        // 其他接口：识别租户ID
        val tenantId = resolveTenantId(request)

        if (tenantId == null) {
            logger.warn("无法识别租户标识 - Host: ${request.serverName}, Path: $path")
            sendErrorResponse(request, response, ErrorCodeEnum.INVALID_PARAMETER, MESSAGE_MISSING_TENANT)
            return
        }

        // 验证租户有效性
        val tenantIdLong = tenantId.toLongOrNull() ?: run {
            logger.warn("租户ID格式无效 - TenantId: $tenantId")
            sendErrorResponse(request, response, ErrorCodeEnum.INVALID_PARAMETER, MESSAGE_MISSING_TENANT)
            return
        }

        if (!tenantResolverService.validateTenant(tenantIdLong)) {
            logger.warn("租户无效或已禁用 - TenantId: $tenantId")
            sendErrorResponse(request, response, ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, MESSAGE_INVALID_TENANT)
            return
        }

        // 查询租户信息
        val tenant = tenantResolverService.getTenantById(tenantIdLong)
        if (tenant == null) {
            logger.warn("租户不存在 - TenantId: $tenantId")
            sendErrorResponse(request, response, ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, MESSAGE_INVALID_TENANT)
            return
        }

        // 设置租户上下文（使用租户代码）
        RequestContext.setTenantId(tenantIdLong)
        RequestContext.setTenantCode(tenant.code ?: "")

        // 解析并设置空间上下文（从 URL 路径）
        // 支持 /admv1/spaces/{spaceId}/xxx 格式的 URL
        val spaceId = extractSpaceIdFromPath(request.requestURI)
        if (spaceId != null) {
            val internalSpaceId = spaceService.getByUuid(spaceId)?.internalId
            if (internalSpaceId != null) {
                RequestContext.setSpaceId(internalSpaceId)
                logger.debug("空间上下文已设置（从 URL 路径） - SpaceId: {}, SpaceUuid: {}", internalSpaceId, spaceId)
            } else {
                logger.warn("无效的空间 ID 格式: $spaceId")
            }
        }

        try {
            logger.debug("租户上下文已设置 - TenantId: ${tenant.internalId}, TenantCode: ${tenant.code}, SpaceId: $spaceId")
            filterChain.doFilter(request, response)
        } finally {
            // RC-1（task-15 修复轮 1）：必须清理完整 RequestContext——此前只 clearSpace，
            // 租户上下文残留线程池 worker，匿名请求（/v1/authn/flow-instances 等 flow 面）
            // 串号继承前请求租户 → TENANT_SCOPED 的 authn_flow_* 表对 tenant_id=0 系统种子
            // 不可见 → 引擎误判「绑定不存在」。SpaceContextFilter 的清理保留为双保险。
            RequestContext.clear()
            logger.debug("TenantResolverFilter 清理完成（tenant + space）")
        }
    }

    /**
     * 嵌入式单租户模式过滤逻辑：
     * 1. 封堵 /sysv1（除 /sysv1/health）→ 404 resource_not_found；
     * 2. 任一显式租户头/参数指向非内置租户 → 403 access_denied；
     * 3. 启动期内置租户尚未播种完成时软失败 404（不缓存 miss，下次重试）；
     * 4. 无租户标识或与内置租户一致时，设置内置租户上下文并在 finally 清理。
     */
    private fun doEmbeddedFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
        path: String,
    ) {
        if (isSysv1Path(path)) {
            if (isSysv1HealthPath(path)) {
                filterChain.doFilter(request, response)
                return
            }
            logger.debug("嵌入式模式已封堵平台端点 - Path: {}", path)
            sendErrorResponse(request, response, ErrorCodeEnum.RESOURCE_NOT_FOUND, MESSAGE_EMBEDDED_SYSV1_DISABLED)
            return
        }

        if (isForeignTenantCode(request.getHeader("X-Tenant-Code")) ||
            isForeignTenantCode(request.getParameter("tenant_code")) ||
            isForeignTenantCode(request.getParameter("tenantCode"))
        ) {
            logger.warn("嵌入式模式拒绝跨租户代码请求 - Path: {}, EmbeddedTenant: {}", path, embeddedProperties.tenantCode)
            sendErrorResponse(request, response, ErrorCodeEnum.ACCESS_DENIED, MESSAGE_EMBEDDED_FOREIGN_TENANT)
            return
        }

        val embeddedTenant = resolveEmbeddedTenant()
        if (embeddedTenant == null) {
            logger.warn("嵌入式内置租户尚未就绪 - TenantCode: {}, Path: {}", embeddedProperties.tenantCode, path)
            sendErrorResponse(request, response, ErrorCodeEnum.RESOURCE_NOT_FOUND, MESSAGE_EMBEDDED_TENANT_NOT_READY)
            return
        }

        if (isForeignTenantId(request.getHeader("X-Tenant-Id"), embeddedTenant) ||
            isForeignTenantId(request.getParameter("tenant_id"), embeddedTenant)
        ) {
            logger.warn("嵌入式模式拒绝跨租户 ID 请求 - Path: {}, EmbeddedTenant: {}", path, embeddedTenant.code)
            sendErrorResponse(request, response, ErrorCodeEnum.ACCESS_DENIED, MESSAGE_EMBEDDED_FOREIGN_TENANT)
            return
        }

        RequestContext.setTenantId(embeddedTenant.internalId)
        RequestContext.setTenantCode(embeddedTenant.code)

        val spaceId = extractSpaceIdFromPath(path)
        if (spaceId != null) {
            val internalSpaceId = spaceService.getByUuid(spaceId)?.internalId
            if (internalSpaceId != null) {
                RequestContext.setSpaceId(internalSpaceId)
                logger.debug("空间上下文已设置（从 URL 路径） - SpaceId: {}, SpaceUuid: {}", internalSpaceId, spaceId)
            } else {
                logger.warn("无效的空间 ID 格式: $spaceId")
            }
        }

        try {
            logger.debug("嵌入式租户上下文已设置 - TenantId: {}, TenantCode: {}", embeddedTenant.internalId, embeddedTenant.code)
            filterChain.doFilter(request, response)
        } finally {
            RequestContext.clear()
        }
    }

    private fun resolveEmbeddedTenant(): CachedEmbeddedTenant? {
        cachedEmbeddedTenant?.let { return it }
        val tenant = tenantResolverService.getTenantByCode(embeddedProperties.tenantCode) ?: return null
        val internalId = tenant.internalId ?: return null
        val resolved = CachedEmbeddedTenant(
            internalId = internalId,
            code = tenant.code ?: embeddedProperties.tenantCode,
            uuid = tenant.id,
        )
        cachedEmbeddedTenant = resolved
        return resolved
    }

    private fun isSysv1Path(path: String): Boolean =
        path == "/sysv1" || path.startsWith("/sysv1/")

    private fun isSysv1HealthPath(path: String): Boolean =
        path == "/sysv1/health" || path.startsWith("/sysv1/health/")

    private fun isForeignTenantCode(suppliedCode: String?): Boolean {
        val trimmed = suppliedCode?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        return trimmed != embeddedProperties.tenantCode
    }

    private fun isForeignTenantId(suppliedUuid: String?, embeddedTenant: CachedEmbeddedTenant): Boolean {
        val trimmed = suppliedUuid?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        val embeddedUuid = embeddedTenant.uuid?.trim()?.takeIf { it.isNotEmpty() }
        if (embeddedUuid != null) {
            return trimmed != embeddedUuid
        }
        val lookedUp = tenantResolverService.getTenantByUuid(trimmed) ?: return true
        return lookedUp.internalId != embeddedTenant.internalId
    }

    /**
     * 多层级租户识别
     *
     * 优先级顺序：
     * 1. Header: X-Tenant-Id
     * 2. Header: X-Tenant-Code
     * 3. URL 参数: tenant_id / tenant_code
     * 4. 自定义域名映射（数据库查询）
     * 5. 子域名: {tenant_code}.uiam.com
     *
     * @param request HTTP请求
     * @return 租户ID，如果无法识别则返回 null
     */
    private fun resolveTenantId(request: HttpServletRequest): String? {
        val host = request.serverName

        // 1. Header - X-Tenant-Id（最高优先级，用于API调用）
        request.getHeader("X-Tenant-Id")?.let { uuid ->
            if (uuid.isNotBlank()) {
                tenantResolverService.getTenantByUuid(uuid)?.internalId?.let {
                    logger.debug("通过 Header X-Tenant-Id 识别租户: $uuid -> $it")
                    return it.toString()
                }
            }
        }

        // 2. Header - X-Tenant-Code
        request.getHeader("X-Tenant-Code")?.let { code ->
            if (code.isNotBlank()) {
                tenantResolverService.getTenantByCode(code)?.internalId?.let {
                    logger.debug("通过 Header X-Tenant-Code 识别租户: $code -> $it")
                    return it.toString()
                }
            }
        }

        // 3. URL 参数 - tenant_id
        request.getParameter("tenant_id")?.let { uuid ->
            if (uuid.isNotBlank()) {
                tenantResolverService.getTenantByUuid(uuid)?.internalId?.let {
                    logger.debug("通过 URL 参数 tenant_id 识别租户: $uuid -> $it")
                    return it.toString()
                }
            }
        }

        // 3.1 URL 参数 - tenant_code (OAuth2 使用）
        request.getParameter("tenant_code")?.let { code ->
            if (code.isNotBlank()) {
                tenantResolverService.getTenantByCode(code)?.internalId?.let {
                    logger.debug("通过 URL 参数 tenant_code 识别租户: $code -> $it")
                    return it.toString()
                }
            }
        }

        // 4. 自定义域名映射（数据库查询）
        tenantResolverService.getTenantByDomain(host)?.internalId?.let {
            logger.debug("通过自定义域名识别租户: $host -> $it")
            return it.toString()
        }

        // 6. 子域名模式 - {tenant_code}.uiam.com（兜底方案）
        val subdomain = extractSubdomain(host)
        if (subdomain != null && subdomain !in RESERVED_SUBDOMAINS) {
            tenantResolverService.getTenantByCode(subdomain)?.internalId?.let {
                logger.debug("通过子域名识别租户: $subdomain -> $it")
                return it.toString()
            }
        }

        logger.warn("无法识别租户 - Host: $host, Headers: ${getHeaderSummary(request)}")
        return null
    }

    /**
     * 提取子域名
     *
     * @param host 主机名
     * @return 子域名，如果无法提取则返回 null
     */
    private fun extractSubdomain(host: String): String? {
        val parts = host.split('.')
        return if (parts.size >= 2) {
            parts[0]
        } else {
            null
        }
    }

    /**
     * 从 URL 路径中提取空间 ID
     *
     * 支持格式：/admv1/spaces/{spaceId}/xxx
     *
     * @param path URL 路径
     * @return 空间 ID，如果路径中不包含则返回 null
     */
    private fun extractSpaceIdFromPath(path: String): String? {
        // 匹配 /admv1/spaces/{spaceId}/xxx 格式
        val pattern = Regex("^/admv1/spaces/([^/]+)")
        val matchResult = pattern.find(path)
        return matchResult?.groupValues?.get(1)
    }

    /**
     * 获取请求头摘要（用于日志）
     */
    private fun getHeaderSummary(request: HttpServletRequest): String {
        val headers = mutableMapOf<String, String>()
        request.getHeader("X-Tenant-Id")?.let { headers["X-Tenant-Id"] = it }
        request.getHeader("X-Tenant-Code")?.let { headers["X-Tenant-Code"] = it }
        return headers.toString()
    }

    /**
     * 发送错误响应
     *
     * 错误响应在本过滤器直出、不经过安全链的 CorsFilter，因此先按共享
     * corsConfigurationSource 的白名单回显 CORS 头（cors.enabled=false 时不回显任何头），
     * 再把业务失败交给统一错误出口；解析器缺席时只写状态码。
     */
    private fun sendErrorResponse(
        request: HttpServletRequest,
        response: HttpServletResponse,
        errorCode: ErrorCodeEnum,
        message: String,
    ) {
        applyCorsHeaders(request, response)
        val resolvers = exceptionResolvers
        if (resolvers != null &&
            MvcExceptionDelegate.resolve(resolvers, request, response, businessProblem(errorCode, message))
        ) {
            return
        }
        response.status = errorCode.httpStatus
    }

    /**
     * 按白名单回显 CORS 头（只对过滤器自己直写的错误响应）
     *
     * 与 SecurityConfig.corsConfigurationSource 同源判定：origin 不在白名单则不回显任何头，
     * 不再使用通配 `*`（REST 标准 §九.4：禁 `*` 与凭据同用）
     */
    private fun applyCorsHeaders(request: HttpServletRequest, response: HttpServletResponse) {
        val origin = request.getHeader(HttpHeaders.ORIGIN) ?: return
        val config = corsConfigurationSource.getCorsConfiguration(request) ?: return
        val allowOrigin = config.checkOrigin(origin) ?: return

        response.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, allowOrigin)
        if (java.lang.Boolean.TRUE == config.allowCredentials) {
            response.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true")
        }
    }
}
