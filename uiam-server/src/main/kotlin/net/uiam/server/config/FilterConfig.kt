package net.uiam.server.config

import net.uiam.authn.filter.PersonalApiKeyAuthFilter
import net.uiam.authn.filter.SpaceContextFilter
import net.uiam.core.context.RequestContext
import net.uiam.core.context.UserContext
import net.uiam.server.security.filter.TenantResolverFilter
import net.uiam.server.security.filter.JwtDebugFilter
import org.springframework.boot.web.servlet.FilterRegistrationBean
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.Ordered
import org.springframework.web.filter.OncePerRequestFilter

/**
 * 过滤器配置
 *
 * @author UIAM Team
 * @since 2026-02-10
 */
@Configuration
class FilterConfig {

    /**
     * 禁用 SpaceContextFilter 的 Servlet 自动注册
     *
     * SpaceContextFilter 已通过 Security Filter Chain (addFilterAfter) 注册，
     * 必须在 JwtAuthenticationFilter 之后执行才能从 SecurityContext 提取用户信息。
     * 如果不禁用自动注册，Servlet Filter 会在 Security Filter Chain 之前执行，
     * 导致 extractFromJwt() 获取不到 authentication，userId 为 null。
     */
    @Bean
    fun spaceContextFilterRegistration(spaceContextFilter: SpaceContextFilter): FilterRegistrationBean<SpaceContextFilter> {
        val registration = FilterRegistrationBean(spaceContextFilter)
        registration.isEnabled = false
        return registration
    }

    /**
     * 禁用 PersonalApiKeyAuthFilter 的 Servlet 自动注册
     *
     * PersonalApiKeyAuthFilter 已通过 Security Filter Chain (addFilterAfter) 注册，
     * 需要在 JwtAuthenticationFilter 之后执行。
     */
    @Bean
    fun personalApiKeyAuthFilterRegistration(personalApiKeyAuthFilter: PersonalApiKeyAuthFilter): FilterRegistrationBean<PersonalApiKeyAuthFilter> {
        val registration = FilterRegistrationBean(personalApiKeyAuthFilter)
        registration.isEnabled = false
        return registration
    }

    /**
     * 注册最外层请求上下文清理过滤器（R13）
     *
     * 优先级：最高（第一个进入、最后离开——finally 收口在所有链路之后）。
     * 覆盖全部路径（含 `/oidc` 前缀 SAS 链与 TenantResolverFilter 豁免路径）：
     * SAS 链处理 grant 签发时写入的 RequestContext/UserContext 租户上下文此前
     * 无配对清理，线程复用后残留租户会把平台基线数据（tenant_id=0）遮蔽，
     * 产生间歇性登录失败（E2E 全套实测：flow START 被残留租户整成 DENIED）。
     * 链内语义不变（各 filter/handler/审计照常可读），仅统一在 HTTP 请求边界
     * 清理，与 SpaceContextFilter 的 finally 收口语义一致。
     */
    @Bean
    fun requestContextCleanupFilterRegistration(): FilterRegistrationBean<RequestContextCleanupFilter> {
        val registration = FilterRegistrationBean(RequestContextCleanupFilter())
        registration.order = Ordered.HIGHEST_PRECEDENCE
        registration.addUrlPatterns("/*")
        return registration
    }

    /**
     * 注册租户解析过滤器
     *
     * 优先级：HIGHEST_PRECEDENCE + 1（在 RequestContextCleanupFilter 之后）
     */
    @Bean
    fun tenantResolverFilterRegistration(tenantResolverFilter: TenantResolverFilter): FilterRegistrationBean<TenantResolverFilter> {
        val registration = FilterRegistrationBean(tenantResolverFilter)
        registration.order = Ordered.HIGHEST_PRECEDENCE + 1
        registration.addUrlPatterns("/*")
        return registration
    }

    /**
     * 注册JWT调试过滤器
     *
     * 优先级：HIGHEST_PRECEDENCE + 2（在TenantResolverFilter之后）
     */
    @Bean
    fun jwtDebugFilterRegistration(jwtDebugFilter: JwtDebugFilter): FilterRegistrationBean<JwtDebugFilter> {
        val registration = FilterRegistrationBean(jwtDebugFilter)
        registration.order = Ordered.HIGHEST_PRECEDENCE + 2
        registration.addUrlPatterns("/*")
        return registration
    }

    /**
     * 全局 JWKS 端点（/oidc/jwks，SAS NimbusJwkSetEndpointFilter 直写响应）的
     * Cache-Control 头（008/077）：资源侧缓存时长有据可依；与协议侧 JWK Source
     * 进程内缓存 TTL、应用级端点的 max-age 对齐（300s），轮换窗口内未知 kid
     * 触发重拉即可收敛。
     */
    @Bean
    fun jwksCacheControlFilterRegistration(): FilterRegistrationBean<JwksCacheControlFilter> {
        val registration = FilterRegistrationBean(JwksCacheControlFilter())
        registration.order = Ordered.HIGHEST_PRECEDENCE + 3
        registration.addUrlPatterns("/oidc/jwks")
        return registration
    }
}

/**
 * 请求边界统一清理 RequestContext / UserContext（R13）。
 *
 * 不覆写 shouldNotFilter：覆盖全部路径的 REQUEST dispatch（含 SAS 的 `/oidc` 前缀）。
 * 链内租户上下文照常可读（各 filter/handler/审计语义不变）；请求结束后无论
 * 正常返回还是异常，一律清空，杜绝线程复用残留。
 */
class RequestContextCleanupFilter : OncePerRequestFilter() {

    override fun doFilterInternal(
        request: jakarta.servlet.http.HttpServletRequest,
        response: jakarta.servlet.http.HttpServletResponse,
        filterChain: jakarta.servlet.FilterChain
    ) {
        try {
            filterChain.doFilter(request, response)
        } finally {
            RequestContext.clear()
            UserContext.clear()
        }
    }
}

/**
 * 仅对 /oidc/jwks 追加 Cache-Control 响应头的透传过滤器。
 */
class JwksCacheControlFilter : OncePerRequestFilter() {

    companion object {
        const val CACHE_CONTROL = "max-age=300, must-revalidate"
    }

    override fun doFilterInternal(
        request: jakarta.servlet.http.HttpServletRequest,
        response: jakarta.servlet.http.HttpServletResponse,
        filterChain: jakarta.servlet.FilterChain
    ) {
        response.setHeader("Cache-Control", CACHE_CONTROL)
        filterChain.doFilter(request, response)
    }
}
