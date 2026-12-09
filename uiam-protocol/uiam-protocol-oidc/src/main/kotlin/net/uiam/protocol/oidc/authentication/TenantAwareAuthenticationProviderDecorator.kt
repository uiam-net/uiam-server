package net.uiam.protocol.oidc.authentication

import org.slf4j.LoggerFactory
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.core.OAuth2ErrorCodes
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationProvider
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider
import net.uiam.core.service.security.TenantStatusGuard
import tech.zhenbei.unilibs.rest.problem.ProblemException
import net.uiam.core.service.security.TenantSuspendedException

/**
 * 租户状态感知的 token 签发装饰器（integration-scenarios 062）。
 *
 * SAS 内置的 client_credentials / refresh_token provider 不感知租户状态——
 * 租户停用后 M2M 应用仍可无限取新 token、refresh 链可续命 30 天。本装饰器
 * 在委托原 provider 前按 client 归属租户（clientSettings `uiam.tenant_id`，
 * 由 UiamRegisteredClientRepository 加载时注入）做一次守卫检查：
 * 停用/过期 → invalid_grant；检查结果经 Redis 缓存 60s（[TenantStatusGuard]）。
 *
 * 另外把 provider 链里的业务失败（如 JWT customizer 的 AIC 门禁抛的 [ProblemException]）翻译成
 * OAuth2 错误：SAS 的 token 端点过滤器只接 OAuth2AuthenticationException，别的异常会逃出
 * 过滤器链落成容器错误页——统一错误出口是 MVC advice，接不到过滤器。
 *
 * @author UIAM Team
 */
class TenantAwareAuthenticationProviderDecorator(
    private val delegate: AuthenticationProvider,
    private val tenantStatusGuard: TenantStatusGuard
) : AuthenticationProvider {

    private val logger = LoggerFactory.getLogger(TenantAwareAuthenticationProviderDecorator::class.java)

    override fun authenticate(authentication: Authentication): Authentication {
        val tenantId = extractClientTenantId(authentication)
        if (tenantId != null) {
            try {
                tenantStatusGuard.requireActive(tenantId)
            } catch (e: TenantSuspendedException) {
                throw OAuth2AuthenticationException(
                    OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, "Tenant is suspended or expired", null),
                    e
                )
            }
        }
        val result = try {
            delegate.authenticate(authentication)
        } catch (e: ProblemException) {
            logger.warn("Token grant denied: code={} detail={}", e.code, e.detail)
            throw OAuth2AuthenticationException(
                OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, e.detail ?: e.code, null),
                e
            )
        }
        return result ?: throw OAuth2AuthenticationException(
            OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, "Delegate provider returned no result", null)
        )
    }

    override fun supports(authentication: Class<*>): Boolean = delegate.supports(authentication)

    /**
     * 从 token-grant 请求中提取客户端归属租户。
     * client_credentials / refresh_token 的 AuthenticationToken.principal 均为
     * OAuth2ClientAuthenticationToken（携带 RegisteredClient）。
     */
    private fun extractClientTenantId(authentication: Authentication): Long? {
        val clientAuth = authentication.principal as? OAuth2ClientAuthenticationToken ?: return null
        val registeredClient = runCatching { clientAuth.registeredClient }.getOrNull() ?: return null
        val tenantId = runCatching {
            registeredClient.clientSettings.getSetting<Number>("uiam.tenant_id")
        }.getOrNull() ?: return null
        return tenantId.toLong()
    }
}

/**
 * 供 AuthorizationServerConfig 的 tokenEndpoint.authenticationProviders 消费：
 * 对默认 provider 列表做原地替换（client_credentials / refresh_token 包租户守卫）。
 */
@org.springframework.stereotype.Component
class TenantAwareProviderCustomizer(private val tenantStatusGuard: TenantStatusGuard) {

    fun decorate(providers: MutableList<AuthenticationProvider>) {
        providers.replaceAll { provider ->
            when (provider) {
                is OAuth2ClientCredentialsAuthenticationProvider,
                is OAuth2RefreshTokenAuthenticationProvider ->
                    TenantAwareAuthenticationProviderDecorator(provider, tenantStatusGuard)

                else -> provider
            }
        }
    }
}
