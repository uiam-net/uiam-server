package net.uiam.protocol.oidc.authentication

import org.slf4j.LoggerFactory
import org.springframework.security.core.Authentication
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository

/**
 * 多候选 client_secret 认证（integration-scenarios 023，双密钥轮换窗口）。
 *
 * SAS 默认 `ClientSecretAuthenticationProvider` 只比对 RegisteredClient.clientSecret
 * 单值（当前 ACTIVE 密钥）——轮换窗口内的旧 secret 会被 invalid_client 拒绝，零停机
 * 轮换无从谈起。本 provider 在 ACTIVE 单值未命中时，继续比对 GRACE 候选哈希集合
 * （[ApplicationSecretReader] 按 clientId 查未过期 GRACE 行）。
 *
 * 安全语义：
 * - 与 SAS 默认一致：BCrypt `matches` 逐候选比较；候选集 ≤2（ACTIVE+GRACE 上限），
 *   时序侧信道面积极小，且 BCrypt 比较本身恒定时间；
 * - 只处理 SAS 已声明 client_secret_basic/post 的客户端；public（none）与
 *   private_key_jwt 客户端交回 SAS 默认链；
 * - 未命中任何候选 → invalid_client（错误信息不区分"密钥错"与"密钥过期"，
 *   避免给攻击者窗口期探测信号）。
 *
 * 注册为 clientAuthentication provider 列表首位（supports 同类型时先到先得）。
 *
 * @author UIAM Team
 */
class UiamClientSecretAuthenticationProvider(
    private val registeredClientRepository: RegisteredClientRepository,
    private val secretReader: net.uiam.protocol.oidc.repository.ApplicationSecretReader
) : AuthenticationProvider {

    private val logger = LoggerFactory.getLogger(UiamClientSecretAuthenticationProvider::class.java)

    /**
     * 与 SAS 默认 ClientSecretAuthenticationProvider 同款：DelegatingPasswordEncoder
     * 按 {bcrypt}/{noop} 前缀分发——主列哈希带 {bcrypt} 前缀（022 批约定）。
     * 项目里的 @Primary BCryptPasswordEncoder 是裸 BCrypt（不认前缀），不能直接用于 matches。
     */
    private val passwordEncoder: org.springframework.security.crypto.password.PasswordEncoder =
        org.springframework.security.crypto.factory.PasswordEncoderFactories.createDelegatingPasswordEncoder()

    companion object {
        private val ERROR_INVALID_CLIENT = OAuth2Error(
            "invalid_client",
            "Client authentication failed",
            null
        )
    }

    override fun authenticate(authentication: Authentication): Authentication? {
        val token = authentication as? OAuth2ClientAuthenticationToken ?: return null
        if (token.clientAuthenticationMethod != ClientAuthenticationMethod.CLIENT_SECRET_BASIC &&
            token.clientAuthenticationMethod != ClientAuthenticationMethod.CLIENT_SECRET_POST
        ) {
            return null
        }

        val clientId = token.principal as? String ?: return null
        val rawSecret = token.credentials as? String ?: return null
        if (clientId.isBlank() || rawSecret.isBlank()) {
            throw OAuth2AuthenticationException(ERROR_INVALID_CLIENT)
        }

        val registeredClient = registeredClientRepository.findByClientId(clientId)
            ?: throw OAuth2AuthenticationException(ERROR_INVALID_CLIENT)

        // 方法-凭证一致性：仅 secret 类客户端走本 provider
        val supportsSecret = registeredClient.clientAuthenticationMethods.any {
            it == ClientAuthenticationMethod.CLIENT_SECRET_BASIC ||
                it == ClientAuthenticationMethod.CLIENT_SECRET_POST
        }
        if (!supportsSecret) {
            throw OAuth2AuthenticationException(ERROR_INVALID_CLIENT)
        }

        // 1. 当前 ACTIVE 密钥（主列）
        if (passwordEncoder.matches(rawSecret, registeredClient.clientSecret)) {
            return authenticated(registeredClient, token)
        }

        // 2. GRACE 候选（宽限窗口内的旧密钥），命中回写 last_used_at
        secretReader.findGraceSecretHashes(clientId).forEach { graceHash ->
            if (passwordEncoder.matches(rawSecret, graceHash)) {
                secretReader.touchLastUsed(graceHash)
                logger.info("Client authenticated with GRACE secret during rotation window: clientId={}", clientId)
                return authenticated(registeredClient, token)
            }
        }

        throw OAuth2AuthenticationException(ERROR_INVALID_CLIENT)
    }

    private fun authenticated(
        registeredClient: RegisteredClient,
        authentication: OAuth2ClientAuthenticationToken
    ): OAuth2ClientAuthenticationToken =
        OAuth2ClientAuthenticationToken(
            registeredClient,
            authentication.clientAuthenticationMethod,
            registeredClient.clientSettings
        )

    override fun supports(authentication: Class<*>): Boolean =
        OAuth2ClientAuthenticationToken::class.java.isAssignableFrom(authentication)
}
