package net.uiam.protocol.oidc.controller

import net.uiam.authn.service.IApplicationService
import net.uiam.protocol.oidc.metadata.OidcProviderMetadataFactory
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

/**
 * OIDC 发现端点控制器
 *
 * 处理 OIDC 发现端点的请求，返回 OpenID Connect 提供者配置信息
 *
 * @author UIAM Team
 */
@Tag(name = "🔗 全局 OIDC 协议", description = "全局 OpenID Connect 发现端点、JWKS 公钥端点")
@RestController
class OidcDiscoveryController {

    private val logger = LoggerFactory.getLogger(OidcDiscoveryController::class.java)

    @Autowired
    private lateinit var authorizationServerSettings: org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings

    @Autowired
    private lateinit var applicationService: IApplicationService

    /**
     * 全局 OIDC 发现端点
     *
     * 返回 OpenID Connect 提供者配置信息（全局默认配置）。
     * 字段构建统一走 [OidcProviderMetadataFactory]——与根路径 /.well-known 元数据
     * 注入 filter 共用单一事实源，声明与实现一致（S091）。
     */
    @GetMapping("/v1/oidc/.well-known/openid-configuration")
    fun getOidcProviderConfiguration(): Map<String, Any> {
        logger.info("Received request for OIDC provider configuration")
        return OidcProviderMetadataFactory.build(authorizationServerSettings)
    }
}
