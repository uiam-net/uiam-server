package net.uiam.protocol.oidc.controller

import net.uiam.authn.service.IApplicationService
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

/**
 * OIDC 发现端点控制器
 *
 * 处理 OIDC 发现端点的请求，返回 OpenID Connect 提供者配置信息
 *
 * @author UIAM Team
 */
@Tag(name = "🔗 应用级 OIDC 协议", description = "应用级 OpenID Connect 发现端点、JWKS 公钥端点")
@RequestMapping("/v1")
@RestController
class AppOidcDiscoveryController {

    private val logger = LoggerFactory.getLogger(AppOidcDiscoveryController::class.java)

    @Autowired
    private lateinit var authorizationServerSettings: AuthorizationServerSettings

    @Autowired
    private lateinit var applicationService: IApplicationService

    /**
     * 获取应用级 OIDC 提供者配置
     */
    @GetMapping("/authn/{app}/oidc/.well-known/openid-configuration")
    fun getProviderConfiguration(@PathVariable("app") appCode: String): Map<String, Any> {
        logger.info("Getting OIDC provider configuration for app: $appCode")

        // TODO: 验证应用是否存在
        // val application = applicationMapper.selectList(...).firstOrNull { ... }
        // if (application == null) {
        // }

        val issuer = AuthorizationServerContextHolder.getContext()?.issuer
            ?: authorizationServerSettings.issuer.orEmpty()
        val providerConfiguration = mutableMapOf<String, Any>()
        providerConfiguration["issuer"] = issuer
        providerConfiguration["authorization_endpoint"] = "$issuer/v1/authn/${appCode}/authorize"
        providerConfiguration["token_endpoint"] = "$issuer/v1/authn/${appCode}/token"
        providerConfiguration["jwks_uri"] = "$issuer/oauth2/jwks.json?appId=${appCode}"
        providerConfiguration["token_introspection_endpoint"] = "$issuer/v1/authn/${appCode}/introspect"
        providerConfiguration["token_revocation_endpoint"] = "$issuer/v1/authn/${appCode}/revoke"
        providerConfiguration["end_session_endpoint"] = "$issuer/v1/authn/${appCode}/logout"
        providerConfiguration["response_types_supported"] = listOf("code", "token", "id_token")
        providerConfiguration["grant_types_supported"] = listOf("authorization_code", "client_credentials", "refresh_token", "password")
        providerConfiguration["scopes_supported"] = listOf("openid", "profile", "email")
        providerConfiguration["id_token_signing_alg_values_supported"] = listOf("RS256")

        return providerConfiguration
    }

    /**
     * 获取应用级 JWKS 公钥
     *
     * 注意：实际实现在 uiam-authn-biz 的 ApplicationJwksController
     * 这里只是路由转发
     */
    @GetMapping("/authn/{app}/oidc/.well-known/jwks.json")
    fun getJwksByAppCode(@PathVariable("app") appCode: String): Map<String, Any> {
        logger.info("Getting JWKS for app: $appCode")

        // TODO: 重定向到实际的 JWKS 端点
        // return ResponseEntity.redirect("/oauth2/jwks.json?appId=${appCode}").build()

        val jwksResponse = mapOf(
            "keys" to emptyList<Any>(),
            "message" to "Application JWKS endpoint - see /oauth2/jwks.json?appId={appId}"
        )

        return jwksResponse
    }
}
