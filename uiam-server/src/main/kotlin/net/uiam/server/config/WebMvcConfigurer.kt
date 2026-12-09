package net.uiam.server.config

import tech.zhenbei.unilibs.web.config.WebMvcBaseConfigurer
import tech.zhenbei.unilibs.web.property.WebProperties
import org.springframework.context.annotation.Configuration
import org.springframework.web.servlet.i18n.LocaleChangeInterceptor

/**
 * Web MVC 配置
 *
 * 继承 unilibs 框架的 WebMvcBaseConfigurer，提供统一的 Web MVC 配置
 * 包括：
 * - 静态资源映射
 * - 拦截器注册
 * - 格式化器配置
 *
 * 注意：CORS 配置在 SecurityConfig 中通过 Spring Security 实现
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
@Configuration
open class WebMvcConfigurer(
    resourceMapping: WebProperties.ResourceMapping,
    localeChangeInterceptor: LocaleChangeInterceptor
) : WebMvcBaseConfigurer(resourceMapping, localeChangeInterceptor) {
    // CORS 配置已移至 SecurityConfig.corsConfigurationSource()
    // 不再需要单独的 CorsFilter Bean，避免配置冲突
}
