package net.uiam.protocol.oidc.provider

import net.uiam.protocol.oidc.config.OidcProtocolConfig
import net.uiam.protocol.provider.AbstractProtocolProvider
import org.slf4j.LoggerFactory
import org.springframework.security.core.Authentication
import org.springframework.stereotype.Component

/**
 * OIDC 协议提供者
 *
 * 实现 OpenID Connect 协议的核心功能
 *
 * @author UIAM Team
 */
@Component
open class OidcProtocolProvider(
    private val oidcConfig: OidcProtocolConfig
) : AbstractProtocolProvider(oidcConfig) {

    private val logger = LoggerFactory.getLogger(OidcProtocolProvider::class.java)

    override fun supports(authentication: Authentication): Boolean {
        // 支持 OAuth2 相关的认证类型
        val className = authentication.javaClass.name
        return className.contains("OAuth2") || className.contains("Oidc")
    }

    override fun initialize() {
        logger.info("Initializing OIDC Protocol Provider")
        logger.info("OIDC Issuer URL: ${oidcConfig.getProperties().issuerUrl}")
        logger.info("OIDC Token Storage: ${oidcConfig.getProperties().token.storageType}")
    }

    override fun destroy() {
        logger.info("Destroying OIDC Protocol Provider")
    }
}
