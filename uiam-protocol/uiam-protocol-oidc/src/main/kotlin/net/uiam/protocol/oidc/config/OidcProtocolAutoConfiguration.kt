package net.uiam.protocol.oidc.config

import net.uiam.protocol.oidc.config.OidcOpenApiCustomizer
import net.uiam.protocol.oidc.provider.OidcProtocolProvider
import net.uiam.protocol.service.ProtocolRegistry
import org.slf4j.LoggerFactory
import org.springdoc.core.customizers.OpenApiCustomizer
import org.springframework.aot.AotDetector
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.context.ApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration

/**
 * OIDC 协议自动配置
 *
 * @author UIAM Team
 */
@Configuration
@EnableConfigurationProperties(OidcProtocolProperties::class)
@ConditionalOnProperty(
    prefix = "uiam.protocol.oidc",
    name = ["enabled"],
    havingValue = "true",
    matchIfMissing = true
)
open class OidcProtocolAutoConfiguration {

    private val logger = LoggerFactory.getLogger(OidcProtocolAutoConfiguration::class.java)

    @Bean
    open fun oidcProtocolConfig(properties: OidcProtocolProperties): OidcProtocolConfig {
        logger.info("Creating OidcProtocolConfig bean")
        return OidcProtocolConfig(properties)
    }

    @Bean
    open fun oidcProtocolRegistration(
        protocolRegistry: ProtocolRegistry,
        oidcProvider: OidcProtocolProvider
    ): Boolean {
        logger.info("Registering OIDC protocol provider")
        protocolRegistry.register(oidcProvider)
        return true
    }

    @Bean
    open fun oidcOpenApiCustomizer(applicationContext: ApplicationContext): OpenApiCustomizer {
        if (AotDetector.useGeneratedArtifacts()) {
            logger.info("Skipping OIDC OpenAPI customizer during AOT/native execution")
            return OpenApiCustomizer { }
        }
        logger.info("Creating OidcOpenApiCustomizer bean - OAuth2/OIDC endpoints will be added to Swagger")
        val customizer = OidcOpenApiCustomizer()
        return OpenApiCustomizer { openApi ->
            try {
                customizer.customise(openApi, applicationContext)
            } catch (e: Exception) {
                logger.error("Error in OidcOpenApiCustomizer.customise(): ${e.message}", e)
            }
        }
    }
}
