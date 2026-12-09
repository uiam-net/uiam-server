package net.uiam.authn.config

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component

/**
 * CSRF 保护配置属性
 *
 * 配置跨站请求伪造保护策略
 *
 * 对于 REST API（使用 JWT Token 认证），CSRF 保护通常不是必需的
 * 但对于使用 Cookie 的管理界面，启用 CSRF 保护可以增强安全性
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Component
@ConfigurationProperties(prefix = "uiam.security.csrf")
data class CsrfProperties(
    /** 是否启用 CSRF 保护（默认关闭，因为主要使用 JWT Token 认证） */
    var enabled: Boolean = false,

    /**
     * CSRF 保护模式
     * - ignore: 完全禁用（默认，适用于 REST API）
     * - stateless: 无状态模式（不创建 session）
     * - session: 基于 session 的 CSRF Token
     * - custom: 自定义 CSRF Token Repository
     */
    var mode: String = "ignore",

    /** 需要启用 CSRF 保护的路径（仅当 enabled=true 时生效） */
    var protectedPaths: List<String> = listOf("/sysv1/**", "/admv1/**"),

    /** 忽略 CSRF 保护的路径（公共 API） */
    var ignoredPaths: List<String> = listOf(
        "/v3/api-docs/**",
        "/swagger-ui/**",
        "/swagger-ui.html",
        "/scalar/**",
        "/doc.html",
        "/webjars/**",
        "/favicon.ico",
        "/error",
        "/v1/health",
        "/actuator/**",
        "/oidc/**"
    ),

    /** CSRF Token Header 名称（默认使用 X-CSRF-TOKEN） */
    var tokenHeader: String = "X-CSRF-TOKEN",

    /** CSRF Token 参数名称（用于表单提交） */
    var tokenParameter: String = "_csrf",

    /** Session 中 CSRF Token 的属性名 */
    var sessionAttributeName: String = "org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository.CSRF_TOKEN"
)
