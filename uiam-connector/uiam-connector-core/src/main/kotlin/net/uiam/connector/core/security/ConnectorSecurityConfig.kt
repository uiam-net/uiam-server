package net.uiam.connector.core.security

import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.web.servlet.HandlerExceptionResolver

/**
 * Connector 安全组件配置
 *
 * 注册限流过滤器等安全相关 Bean。
 *
 * @author UIAM Team
 * @since 2026-04-10
 */
@Configuration
open class ConnectorSecurityConfig {

    @Bean
    open fun connectorRateLimitFilter(
        redisTemplate: RedisTemplate<String, Any>,
        rateLimitProperties: RateLimitProperties,
        // 超限走统一错误出口：按 bean 名取 MVC 解析器（延迟解析，不把 WebMvc 装配拉进过滤器的依赖图）
        @Qualifier("handlerExceptionResolver") exceptionResolvers: ObjectProvider<HandlerExceptionResolver>,
    ): ConnectorRateLimitFilter {
        return ConnectorRateLimitFilter(redisTemplate, rateLimitProperties, exceptionResolvers)
    }
}
