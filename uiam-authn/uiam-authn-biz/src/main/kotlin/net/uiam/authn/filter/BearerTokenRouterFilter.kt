package net.uiam.authn.filter

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.web.filter.OncePerRequestFilter

/**
 * Bearer Token 前缀路由过滤器
 *
 * 从 Authorization: Bearer header 中提取 token，按前缀分发：
 * - eyJ 开头 → JWT，放行给后续 JwtAuthenticationFilter
 * - sk- 开头 → Personal API Key，标记到 request attribute 后放行
 * - rt- 开头 → RFC 7591 注册令牌（S091，/oidc/register 专用），标记后放行
 * - 其他 → 忽略
 *
 * 注意：此过滤器不使用 @Component，由 SecurityConfig 手动注册到 SecurityFilterChain 中
 *
 * @author UIAM Team
 */
open class BearerTokenRouterFilter : OncePerRequestFilter() {

    companion object {
        private const val AUTHORIZATION_HEADER = "Authorization"
        private const val BEARER_PREFIX = "Bearer "

        /** 常量契约在 authn-api（协议模块 /oidc/register 端点跨模块读取） */
        const val ATTR_TOKEN_TYPE = net.uiam.authn.constant.BearerTokenRouterContract.ATTR_TOKEN_TYPE
        const val ATTR_RAW_TOKEN = net.uiam.authn.constant.BearerTokenRouterContract.ATTR_RAW_TOKEN
        const val TOKEN_TYPE_JWT = net.uiam.authn.constant.BearerTokenRouterContract.TOKEN_TYPE_JWT
        const val TOKEN_TYPE_API_KEY = net.uiam.authn.constant.BearerTokenRouterContract.TOKEN_TYPE_API_KEY
        const val TOKEN_TYPE_REGISTRATION = net.uiam.authn.constant.BearerTokenRouterContract.TOKEN_TYPE_REGISTRATION
    }

    private val logger = LoggerFactory.getLogger(BearerTokenRouterFilter::class.java)

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain
    ) {
        val bearerToken = request.getHeader(AUTHORIZATION_HEADER)

        if (bearerToken != null && bearerToken.startsWith(BEARER_PREFIX)) {
            val token = bearerToken.substring(BEARER_PREFIX.length).trim()

            when {
                token.startsWith("eyJ") -> {
                    request.setAttribute(ATTR_TOKEN_TYPE, TOKEN_TYPE_JWT)
                    request.setAttribute(ATTR_RAW_TOKEN, token)
                }
                token.startsWith("sk-") -> {
                    request.setAttribute(ATTR_TOKEN_TYPE, TOKEN_TYPE_API_KEY)
                    request.setAttribute(ATTR_RAW_TOKEN, token)
                }
                // RFC7591：注册令牌不是 JWT，标记类型令 JwtAuthenticationFilter 跳过解析，
                // 原文留在 ATTR_RAW_TOKEN 供 DCR 端点校验
                token.startsWith("rt-") -> {
                    request.setAttribute(ATTR_TOKEN_TYPE, TOKEN_TYPE_REGISTRATION)
                    request.setAttribute(ATTR_RAW_TOKEN, token)
                }
            }
        }

        filterChain.doFilter(request, response)
    }
}
