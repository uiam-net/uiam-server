package net.uiam.protocol.header.config

import org.slf4j.LoggerFactory
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import net.uiam.protocol.header.service.Oauth2ProxyConfigGenerator

/**
 * Header 协议自动配置（app-protocol-adapter task-7）
 *
 * 注册 [Oauth2ProxyConfigGenerator] bean（受 uiam.protocol.header.enabled 门控）。
 *
 * ⚠️ 刻意不 @Bean HeaderUserinfoController（review fix）：
 * 1. Spring 7 的 RequestMappingHandlerMapping.isHandler 只认 @Controller——controller
 *    必须保留 @RestController 才有路由；而 @RestController 的 @Controller 元注解会被
 *    组件扫描（UiamServerApplication scanBasePackages 覆盖整个 net.uiam）捕获，
 *    若此处再 @Bean 即双注册，靠 allow-bean-definition-overriding 掩盖冲突。
 * 2. 因此 controller 的唯一注册路径 = 组件扫描，其类上 @ConditionalOnProperty 用同一
 *    uiam.protocol.header.enabled 门控——enabled=false 时扫描跳过、端点真关停。
 *
 * ⚠️ 硬裁定：HeaderProtocolProvider 不在此注册——它不是 Spring bean，
 * 也不得进入 ProtocolRegistry（其 getProtocolTypeEnum() 为 OIDC，会被
 * ProtocolRegistry 按 enum 覆盖式收集，覆盖 OidcProtocolProvider 导致 OIDC 全挂）。
 */
@Configuration
@EnableConfigurationProperties(HeaderProtocolProperties::class)
@ConditionalOnProperty(
    prefix = "uiam.protocol.header",
    name = ["enabled"],
    havingValue = "true",
    matchIfMissing = true
)
open class HeaderProtocolAutoConfiguration {

    private val logger = LoggerFactory.getLogger(HeaderProtocolAutoConfiguration::class.java)

    @Bean
    open fun oauth2ProxyConfigGenerator(): Oauth2ProxyConfigGenerator {
        logger.info("Creating Oauth2ProxyConfigGenerator bean")
        return Oauth2ProxyConfigGenerator()
    }
}
