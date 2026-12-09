package net.uiam.protocol.oidc.metadata

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.slf4j.LoggerFactory
import org.springframework.http.HttpMethod
import org.springframework.http.MediaType
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher
import org.springframework.security.web.util.matcher.OrRequestMatcher
import org.springframework.security.web.util.matcher.RequestMatcher
import org.springframework.web.filter.OncePerRequestFilter
import tools.jackson.databind.json.JsonMapper

/**
 * 根路径 well-known 元数据注入 filter（S091）
 *
 * SAS 7 的 endpointsMatcher 拦截 `/.well-known/oauth-authorization-server`（RFC 8414）
 * 与 `/.well-known/openid-configuration`，其自带元数据端点不包含 `registration_endpoint`
 * 且 MVC 控制器不可达——本 filter 经 `addFilterBefore` 注入 SAS 链，命中两条路径时
 * 直接写出与 /v1 discovery 同源的完整元数据（含 `registration_endpoint`）并短路。
 *
 * Codex/rmcp 的发现序列（issuer 无路径时）只探测这两个根路径 URL，不回退 /v1 路径
 * ——没有本 filter，DCR-only 客户端在发现阶段即失败（"No authorization support"）。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
class WellKnownMetadataFilter(
    /** 元数据构建回调（与 OidcDiscoveryController 同源的 OidcProviderMetadataFactory） */
    private val metadataSupplier: () -> Map<String, Any>,
    private val objectMapper: JsonMapper = JsonMapper.builder().build()
) : OncePerRequestFilter() {

    private val logger = LoggerFactory.getLogger(WellKnownMetadataFilter::class.java)

    private val requestMatcher: RequestMatcher = OrRequestMatcher(
        PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.GET, "/.well-known/oauth-authorization-server"),
        PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.GET, "/.well-known/openid-configuration")
    )

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain
    ) {
        if (!requestMatcher.matches(request)) {
            filterChain.doFilter(request, response)
            return
        }
        val metadata = metadataSupplier()
        response.status = HttpServletResponse.SC_OK
        response.contentType = MediaType.APPLICATION_JSON_VALUE
        response.writer.write(objectMapper.writeValueAsString(metadata))
        logger.debug("Served well-known provider metadata at {}", request.requestURI)
    }
}
