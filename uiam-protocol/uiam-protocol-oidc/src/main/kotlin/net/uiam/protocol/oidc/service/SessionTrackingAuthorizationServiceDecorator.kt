package net.uiam.protocol.oidc.service

import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import net.uiam.protocol.oidc.config.ResourceIndicators
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

/**
 * OAuth2 授权记录持久化装饰器（S091×008 RFC 8707）。
 *
 * 无状态 SPA 架构下已彻底移除基于 HttpSession 的 `op_session_id` 生成与读取；
 * 仅保留 RFC 8707 `resource` 指示符从 `OAuth2AuthorizationRequest` 到顶层属性的提升，
 * 确保 refresh token 链后续复制 attributes 时资源受众绑定不丢失。
 * 伴生常量与 [encodeSid] 保留供历史授权记录与 [JwtTokenCustomizerConfig] 兼容读取。
 */
class SessionTrackingAuthorizationServiceDecorator(
    private val delegate: OAuth2AuthorizationService
) : OAuth2AuthorizationService by delegate {

    override fun save(authorization: OAuth2Authorization) {
        // S091×008：RFC 8707——authorize 存档时把 resource 指示符从 OAuth2AuthorizationRequest
        // hoist 为顶层属性，refresh/后续授权更新复制 attributes 后绑定不丢（SAS refresh provider
        // 保留既有 attributes）。
        val shouldHoistResource = authorization
            .getAttribute<List<String>>(ResourceIndicators.ATTR_RESOURCE)
            .isNullOrEmpty()
        val resources = if (shouldHoistResource) {
            ResourceIndicators.fromAuthorization(authorization)
        } else {
            emptyList()
        }

        if (resources.isEmpty()) {
            delegate.save(authorization)
            return
        }
        delegate.save(
            OAuth2Authorization.from(authorization)
                .attributes { attrs ->
                    attrs[ResourceIndicators.ATTR_RESOURCE] = resources
                }
                .build()
        )
    }

    companion object {
        const val ATTR_OP_SESSION_ID = "op_session_id"
        const val ATTR_OP_SESSION_CREATED = "op_session_created"

        /**
         * 与 SAS 7 OidcLogoutAuthenticationProvider.createHash 同一约定
         * （SHA-256 US-ASCII → Base64URL 无填充，字节码核验 2026-09-17）。
         */
        fun encodeSid(sessionId: String): String =
            Base64.getUrlEncoder().withoutPadding()
                .encodeToString(
                    MessageDigest.getInstance("SHA-256")
                        .digest(sessionId.toByteArray(StandardCharsets.US_ASCII))
                )
    }
}
