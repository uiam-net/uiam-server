package net.uiam.authn.filter

import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.protocol.oidc.service.IActiveTokenService
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.core.convert.converter.Converter
import org.springframework.http.HttpHeaders
import org.springframework.security.authentication.AuthenticationServiceException
import org.springframework.security.core.Authentication
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.web.filter.OncePerRequestFilter
import org.springframework.web.servlet.HandlerExceptionResolver
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.businessProblem
import net.uiam.core.service.security.MembershipSuspendedException
import net.uiam.core.service.security.TenantSuspendedException
import net.uiam.core.web.MvcExceptionDelegate
import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import net.uiam.authn.filter.BearerTokenRouterFilter
import net.uiam.authn.security.DpopProofValidator
import tech.zhenbei.unilibs.rest.problem.ProblemException
import jakarta.servlet.http.HttpServletResponse

/**
 * JWT 认证过滤器
 *
 * 验证 JWT token 并检查：
 * 1. Token 是否在黑名单中（已撤销）
 * 2. Token 是否在活跃列表中（单设备登录）
 *
 * 公开端点白名单：这些路径不需要 JWT 认证，即使提供了无效 Token 也不会报错
 *
 * 令牌无效 / 已撤销的 401 不再手写响应体，而是交给 MVC 异常解析器（统一错误出口，
 * 见 [MvcExceptionDelegate]）：码分别为 `token_invalid` / `token_revoked` / `account_disabled`
 * （授权转换器对停用租户、禁用成员的存量 token 断流）；`WWW-Authenticate: Bearer
 * error="invalid_token"` 质询头保留（RFC 6750）。其余异常原样上抛——过滤器链里没有
 * 统一错误出口可接，逃逸即 500。
 *
 * @author UIAM Team
 */
open class JwtAuthenticationFilter(
    private val jwtDecoder: JwtDecoder,
    private val activeTokenService: IActiveTokenService,
    private val tokenBlacklistService: ITokenBlacklistService,
    private val jwtAuthenticationConverter: Converter<Jwt, Collection<org.springframework.security.core.GrantedAuthority>>,
    /** 统一错误出口的委托对象；缺席时只写状态码与质询头 */
    private val exceptionResolvers: ObjectProvider<HandlerExceptionResolver>? = null,
    /** RFC 9449 DPoP 证明校验器（仅当 JWT 携带 cnf.jkt 时强制校验） */
    private val dpopProofValidator: DpopProofValidator? = null,
) : OncePerRequestFilter() {

    private data class PublicPathRule(
        val pattern: Regex,
        val method: String? = null,
    ) {
        fun matches(requestMethod: String, requestPath: String): Boolean {
            if (method != null && !method.equals(requestMethod, ignoreCase = true)) {
                return false
            }
            return pattern.matches(requestPath)
        }
    }

    companion object {
        private const val AUTHORIZATION_HEADER = "Authorization"
        private const val BEARER_PREFIX = "Bearer "

        /**
         * 公开端点白名单（支持按 HTTP 方法 + 路径正则匹配）
         * 这些路径不需要 JWT 认证，即使提供了 Token 也不会验证
         */
        private val PUBLIC_PATHS = listOf(
            PublicPathRule(Regex("/sysv1/system/.*")),           // 系统初始化相关接口
            PublicPathRule(Regex("/v1/login")),                   // 登录接口
            PublicPathRule(Regex("/v1/login/select-tenant"), method = "POST"), // 匿名租户选择
            PublicPathRule(Regex("/v1/refresh")),                 // 刷新令牌
            PublicPathRule(Regex("/v1/register")),                // 自注册接口
            PublicPathRule(Regex("/v1/invite/[^/]+")),            // 邀请码注册接口
            PublicPathRule(Regex("/v1/user/password/reset/.*")),  // 密码重置接口
            // 一次性密码改密（HR 签发流，D6）：未登录可调用
            PublicPathRule(Regex("/v1/user/password/one-time/change"), method = "POST"),
            PublicPathRule(Regex("/v1/captcha(/.*)?")),           // 验证码接口
            // 显式匿名 /v1/auth/* 接口（严禁 /v1/auth/.* 通配；/authorize、/authorize/params、/consent 必须校验 JWT）
            PublicPathRule(Regex("/v1/auth/login-options")),
            PublicPathRule(Regex("/v1/auth/mfa/verify")),
            PublicPathRule(Regex("/v1/auth/available-tenants")),
            PublicPathRule(Regex("/v1/auth/authorize/validate")),
            PublicPathRule(Regex("/v1/auth/me")),
            // 认证 flow 执行面、Passkey 匿名断言、Bridge 一次性票据
            PublicPathRule(Regex("/v1/authn/flow-instances(/.*)?")),
            PublicPathRule(Regex("/v1/authn/passkey/assertion/.*"), method = "POST"),
            PublicPathRule(Regex("/v1/authn/bridge/consume"), method = "POST"),
            // 扫码确认登录：仅 create + poll 公开，confirm/deny 必须校验 JWT
            PublicPathRule(Regex("/v1/authn/qr/sessions"), method = "POST"),
            PublicPathRule(Regex("/v1/authn/qr/sessions/[^/]+"), method = "GET"),
            PublicPathRule(Regex("/v1/health")),                  // 健康检查
            PublicPathRule(Regex("/v1/public/.*")),               // 公开接口（无需认证）
            PublicPathRule(Regex("/actuator/health")),            // Spring Actuator 健康检查
            PublicPathRule(Regex("/actuator/prometheus")),        // 081: Prometheus 指标抓取（限内网/网关 ACL）
            PublicPathRule(Regex("/v3/api-docs.*")),              // OpenAPI 文档
            PublicPathRule(Regex("/swagger-ui.*")),               // Swagger UI
            PublicPathRule(Regex("/scalar.*")),                   // Scalar UI
            PublicPathRule(Regex("/doc\\.html")),                 // Knife4j UI
            PublicPathRule(Regex("/v1/oidc/.*")),                 // OIDC 端点
            PublicPathRule(Regex("/v1/api-keys/introspect")),     // API Key 内省端点
            PublicPathRule(Regex("/v1/outbound-oauth/callback")), // 2B 出站 3LO 浏览器回调
            PublicPathRule(Regex("/\\.well-known/ssf-configuration")),
            PublicPathRule(Regex("/\\.well-known/agent-card\\.json")),
            PublicPathRule(Regex("/oauth2/workload-token")),
            // 社交登录连接器（登录页无 JWT）。例外：绑定 / 解绑 / 列举社交身份须登录，
            // 目标身份由控制器比对 JWT 的 identity_uuid——这两类路径不得跳过 JWT 解析
            PublicPathRule(Regex("/v1/connectors/(?!identities$)(?![^/]+/bind$).*"))
        )
    }

    private val logger = LoggerFactory.getLogger(JwtAuthenticationFilter::class.java)

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain
    ) {
        val requestPath = request.requestURI
        logger.debug("JwtAuthenticationFilter 处理请求: {} {}", request.method, requestPath)

        try {
            // 检查是否是公开路径
            val isPublicPath = PUBLIC_PATHS.any { rule ->
                rule.matches(request.method, requestPath)
            }

            if (isPublicPath) {
                logger.debug("公开路径，跳过 JWT 认证: $requestPath")
                filterChain.doFilter(request, response)
                return
            }

            val token = extractToken(request)

            // 如果 BearerTokenRouterFilter 已标记为 API Key / 注册令牌类型，跳过 JWT 解析
            // （RFC7591 注册令牌是 rt- 前缀不透明串，由 /oidc/register 端点自行校验）
            val tokenType = request.getAttribute(BearerTokenRouterFilter.ATTR_TOKEN_TYPE) as? String
            if (tokenType == BearerTokenRouterFilter.TOKEN_TYPE_API_KEY ||
                tokenType == BearerTokenRouterFilter.TOKEN_TYPE_REGISTRATION
            ) {
                logger.debug("非 JWT 类型 token（{}），跳过 JWT 解析: $requestPath", tokenType)
                filterChain.doFilter(request, response)
                return
            }

            if (token != null) {
                // 令牌本体是凭据材料：不进日志（连前缀都不记，JVM 日志会被采集）
                logger.debug("发现 JWT Token，长度: {}", token.length)

                // 解析 JWT
                val jwt = jwtDecoder.decode(token)

                // 检查 Token 是否在黑名单中（已撤销/已登出）
                val jti = jwt.id
                if (jti != null && tokenBlacklistService.isBlacklisted(jti)) {
                    logger.warn("Token 已被撤销（黑名单）: jti={}", jti)
                    reject(request, response, ErrorCodeEnum.TOKEN_REVOKED, "令牌已被撤销")
                    return
                }

                // P3-A + Batch 2: 若令牌绑定了 cnf.jkt 或客户端使用 RFC 9449 `Authorization: DPoP`，强制校验 DPoP 证明头
                val cnfJkt = (jwt.claims["cnf"] as? Map<*, *>)?.get("jkt")?.toString()?.takeIf { it.isNotBlank() }
                val authSchemeIsDpop = request.getHeader(AUTHORIZATION_HEADER)?.startsWith("DPoP ", ignoreCase = true) == true
                if (cnfJkt != null || authSchemeIsDpop) {
                    val dpopHeader = request.getHeader("DPoP")
                    if (dpopHeader.isNullOrBlank() || dpopProofValidator == null) {
                        reject(request, response, ErrorCodeEnum.AUTHENTICATION_FAILED, "缺少有效的 DPoP 证明头")
                        return
                    }
                    try {
                        dpopProofValidator.verifyProof(
                            dpopHeader = dpopHeader,
                            httpMethod = request.method,
                            httpUri = request.requestURL.toString(),
                            accessToken = token,
                            expectedJkt = cnfJkt
                        )
                    } catch (ex: ProblemException) {
                        reject(request, response, ErrorCodeEnum.AUTHENTICATION_FAILED, ex.detail ?: "DPoP 证明校验失败")
                        return
                    }
                }

                // 使用自定义 converter 获取 authorities
                val authorities = jwtAuthenticationConverter.convert(jwt)
                    ?: emptyList()
                logger.debug("JWT authorities 数量: {}", authorities.size)

                // 创建认证对象并设置到 SecurityContext
                val authentication: Authentication = JwtAuthenticationToken(jwt, authorities)
                SecurityContextHolder.getContext().authentication = authentication
            } else {
                logger.debug("未找到 JWT Token，继续处理请求: {}", requestPath)
            }

            filterChain.doFilter(request, response)
        } catch (ex: Exception) {
            when (ex) {
                // 授权转换器对停用/过期租户、禁用/离职成员的存量 token 断流（062 / 018：一律 401）
                is AuthenticationServiceException -> {
                    val (errorCode, message) = when (ex.cause) {
                        is TenantSuspendedException ->
                            ErrorCodeEnum.ACCOUNT_DISABLED to "租户已停用或过期"
                        is MembershipSuspendedException ->
                            ErrorCodeEnum.ACCOUNT_DISABLED to "成员已被禁用或离职"
                        else -> ErrorCodeEnum.AUTHENTICATION_FAILED to "认证失败"
                    }
                    logger.warn("JWT 主体状态校验拒绝 [路径: {}] 原因: {}", requestPath, ex.message)
                    reject(request, response, errorCode, message)
                }
                is org.springframework.security.oauth2.jwt.JwtException,
                is org.springframework.security.oauth2.core.OAuth2AuthenticationException -> {
                    // 解码器消息可能带攻击者可控的头部内容与密钥配置细节：只进日志，不出网
                    logger.warn("JWT 认证失败 [路径: {}] 类型: {} 原因: {}", requestPath, ex.javaClass.simpleName, ex.message)
                    reject(request, response, ErrorCodeEnum.TOKEN_INVALID, "令牌无效或已过期")
                }
                // 其余异常原样上抛：过滤器链里没有统一错误出口可接（advice 只管到达控制器的请求），
                // 逃逸即 500——这是忠实的结果，不要在这里包装成 401 掩盖服务端故障
                else -> throw ex
            }
        }
    }

    /**
     * 令牌被拒：RFC 6750 质询头 + 统一错误出口（解析器缺席时只写状态码）。
     */
    private fun reject(
        request: HttpServletRequest,
        response: HttpServletResponse,
        errorCode: ErrorCodeEnum,
        message: String,
    ) {
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")
        val resolvers = exceptionResolvers
        if (resolvers != null && MvcExceptionDelegate.resolve(resolvers, request, response, businessProblem(errorCode, message))) {
            return
        }
        response.status = HttpServletResponse.SC_UNAUTHORIZED
    }

    /**
     * 从请求头中提取 JWT token
     *
     * @param request HTTP 请求
     * @return JWT token，如果不存在或无效则返回 null
     */
    private fun extractToken(request: HttpServletRequest): String? {
        val rawHeader = request.getHeader(AUTHORIZATION_HEADER) ?: return null
        val token = when {
            rawHeader.startsWith(BEARER_PREFIX) -> rawHeader.substring(BEARER_PREFIX.length)
            rawHeader.startsWith("DPoP ", ignoreCase = true) -> rawHeader.substring(5)
            else -> return null
        }

        // 过滤掉无效的 Token 值（前端可能发送 undefined 或 null 字符串）
        val trimmedToken = token.trim()
        if (trimmedToken.isEmpty() ||
            trimmedToken.equals("undefined", ignoreCase = true) ||
            trimmedToken.equals("null", ignoreCase = true)
        ) {
            logger.debug("检测到无效 Token 值: '$trimmedToken'，将被忽略")
            return null
        }

        return trimmedToken
    }
}
