package net.uiam.protocol.oidc.authentication

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtDecoderFactory
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder
import org.springframework.security.oauth2.server.authorization.authentication.JwtClientAssertionDecoderFactory
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import java.util.concurrent.ConcurrentHashMap

/**
 * client_assertion（RFC 7523）钉扎公钥验签器（integration-scenarios 025）。
 *
 * SAS 7.1 默认的 [JwtClientAssertionDecoderFactory] 对 private_key_jwt 只支持
 * `ClientSettings.jwkSetUrl`（HTTP 远程拉取客户端 JWKS）；uiam 的模型是**公钥登记在库**
 * （`authn_applications.jwk_set`，管理端 PUT /admv1/applications/{id}/jwks 上传）——
 * 私钥永不离开集成方、平台零出网依赖。本工厂把钉扎公钥经 RegisteredClient 的
 * clientSettings 传入（[PINNED_JWK_SET]，由 UiamRegisteredClientRepository 装配），
 * 本地构建 Nimbus 验签器，不再回源 HTTP。
 *
 * 断言语义校验（iss/sub=client_id、aud=token 端点、exp/nbf）复用 SAS 默认
 * [JwtClientAssertionDecoderFactory.DEFAULT_JWT_VALIDATOR_FACTORY]，行为与官方一致。
 *
 * client_secret_jwt（对称 HMAC）路径原样委托 SAS 默认工厂——client secret 即密钥，
 * 无需钉扎。方法-凭证一致性由 SAS provider 执法：RegisteredClient 只挂
 * authentication_method 声明的方法，用 secret 认证 private_key_jwt 应用（或反之）
 * 会被对应 provider 以 invalid_client 拒绝。
 *
 * @author UIAM Team
 */
class UiamJwtClientAssertionDecoderFactory : JwtDecoderFactory<RegisteredClient> {

    companion object {
        /** 钉扎公钥 JWK Set JSON 在 ClientSettings 中的设置键（UiamRegisteredClientRepository 写入） */
        const val PINNED_JWK_SET = "uiam.client.pinned-jwk-set"

        private const val RFC_7523_ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc7523#section-3"

        /**
         * 非对称签名白名单（025 验收：RS256/ES256）；
         * ClientSettings 显式配置 token_endpoint_auth_signing_alg 时以配置为准
         */
        private val DEFAULT_ALGORITHMS: Set<JWSAlgorithm> = setOf(JWSAlgorithm.RS256, JWSAlgorithm.ES256)
    }

    /** client_secret_jwt 等对称路径沿用 SAS 默认工厂（secret 派生 HMAC） */
    private val stock = JwtClientAssertionDecoderFactory()

    /**
     * 解码器缓存：键含 JWK Set 内容哈希——管理端轮换公钥（PUT 新 JWK Set）后
     * 无需重启即换新解码器；内容未变时命中缓存（JWKSet 解析本身廉价，缓存只挡重复构建）
     */
    private val decoderCache = ConcurrentHashMap<String, JwtDecoder>()

    override fun createDecoder(registeredClient: RegisteredClient): JwtDecoder {
        if (!registeredClient.clientAuthenticationMethods.contains(ClientAuthenticationMethod.PRIVATE_KEY_JWT)) {
            return stock.createDecoder(registeredClient)
        }

        val pinnedJwkSet = registeredClient.clientSettings.getSetting<String>(PINNED_JWK_SET)
            ?: throw OAuth2AuthenticationException(
                OAuth2Error(
                    "invalid_client",
                    "client '${registeredClient.clientId}' declares private_key_jwt but has no registered JWK Set",
                    RFC_7523_ERROR_URI
                )
            )

        val cacheKey = "${registeredClient.clientId}#${pinnedJwkSet.hashCode()}"
        return decoderCache.computeIfAbsent(cacheKey) { buildDecoder(registeredClient, pinnedJwkSet) }
    }

    private fun buildDecoder(client: RegisteredClient, pinnedJwkSetJson: String): JwtDecoder {
        val jwkSet = try {
            JWKSet.parse(pinnedJwkSetJson)
        } catch (e: Exception) {
            throw OAuth2AuthenticationException(
                OAuth2Error("invalid_client", "registered JWK Set is malformed", RFC_7523_ERROR_URI)
            )
        }

        // 白名单算法：默认 RS256/ES256；客户端显式配置签名算法时以其为准（仅非对称算法有效）
        val configuredAlgorithm = client.clientSettings.tokenEndpointAuthenticationSigningAlgorithm
        val algorithms = (configuredAlgorithm as? SignatureAlgorithm)
            ?.let { setOf(JWSAlgorithm(it.name)) }
            ?: DEFAULT_ALGORITHMS

        // 本地不可变 JWK Set：按 kid 选择公钥（多 kid 并存 = 轮换窗口），零 HTTP 出网
        val keySource = JWKSource<SecurityContext> { _, _ -> jwkSet.keys }
        val processor = DefaultJWTProcessor<SecurityContext>().apply {
            jwsKeySelector = JWSVerificationKeySelector(algorithms, keySource)
        }

        val decoder = NimbusJwtDecoder(processor)
        // 复用 SAS 默认断言语义校验：iss/sub=clientId、aud ∈ {issuer, issuer+各端点}、exp/nbf
        decoder.setJwtValidator(JwtClientAssertionDecoderFactory.DEFAULT_JWT_VALIDATOR_FACTORY.apply(client))
        return decoder
    }
}
