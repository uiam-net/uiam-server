package net.uiam.protocol.oidc.config

import net.uiam.protocol.oidc.authentication.OAuth2PasswordAuthenticationConverter
import net.uiam.protocol.oidc.authentication.OAuth2PasswordAuthenticationProvider
import net.uiam.protocol.oidc.authentication.OAuth2TokenExchangeAuthenticationConverter
import net.uiam.protocol.oidc.authentication.OAuth2TokenExchangeAuthenticationProvider
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.Ordered
import org.springframework.core.annotation.Order
import org.springframework.security.config.Customizer
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtEncoder
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator
import org.springframework.security.oauth2.server.authorization.token.OAuth2AccessTokenGenerator
import org.springframework.security.oauth2.server.authorization.token.OAuth2RefreshTokenGenerator
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator
import org.springframework.security.web.SecurityFilterChain

/**
 * Spring Authorization Server 配置
 *
 * 配置 OAuth2/OIDC 授权服务器的核心功能
 *
 * 支持的授权流程：
 * - 授权码模式（Authorization Code）
 * - 客户端凭证模式（Client Credentials）
 * - 刷新令牌（Refresh Token）
 * - 设备码模式（Device Code）
 * - 密码模式（Password Grant - 通过自定义扩展支持）
 *
 * Token 签发策略：
 * - 使用应用级密钥签名
 * - Token.aud = 应用的 client_id
 * - 每个应用都有独立的密钥对
 *
 * @author UIAM Team
 */
@Configuration
open class AuthorizationServerConfig(
    private val oauth2Properties: OAuth2Properties
) {

    private val logger = org.slf4j.LoggerFactory.getLogger(AuthorizationServerConfig::class.java)

    /**
     * OAuth2 密码模式认证提供者
     *
     * 处理用户名密码授权模式的认证逻辑
     */
    @Bean
    open fun oAuth2PasswordAuthenticationProvider(
        userDetailsService: org.springframework.security.core.userdetails.UserDetailsService,
        passwordEncoder: org.springframework.security.crypto.password.PasswordEncoder,
        authorizationService: org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService,
        tokenGenerator: OAuth2TokenGenerator<*>,
        registeredClientRepository: org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository,
        activeTokenService: net.uiam.protocol.oidc.service.IActiveTokenService,
        tenantService: net.uiam.core.service.system.ITenantService,
        loginAttemptTracker: net.uiam.authn.service.ILoginAttemptTracker,
        credentialBaseService: net.uiam.authn.service.ICredentialBaseService
    ): OAuth2PasswordAuthenticationProvider {
        return OAuth2PasswordAuthenticationProvider(
            userDetailsService,
            passwordEncoder,
            authorizationService,
            tokenGenerator,
            registeredClientRepository,
            activeTokenService,
            tenantService,
            loginAttemptTracker,
            credentialBaseService
        )
    }

    /**
     * OAuth2 Token Exchange (RFC 8693) 认证提供者
     *
     * 处理 grant_type=urn:ietf:params:oauth:grant-type:token-exchange 的令牌交换逻辑：
     * 解码 subject_token / actor_token，调用 ITokenExchangeService 完成交换并签发新 token。
     */
    @Bean
    open fun oAuth2TokenExchangeAuthenticationProvider(
        jwtDecoder: org.springframework.security.oauth2.jwt.JwtDecoder,
        tokenExchangeService: net.uiam.authn.service.ITokenExchangeService,
        authorizationService: org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService,
        tokenGenerator: OAuth2TokenGenerator<*>,
        registeredClientRepository: org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository,
        dsl: org.jooq.DSLContext,
        tenantService: net.uiam.core.service.system.ITenantService
    ): OAuth2TokenExchangeAuthenticationProvider {
        return OAuth2TokenExchangeAuthenticationProvider(
            jwtDecoder,
            tokenExchangeService,
            authorizationService,
            tokenGenerator,
            registeredClientRepository,
            dsl,
            tenantService
        )
    }

    /**
     * 授权服务器安全过滤器链
     *
     * 配置 OAuth2 授权服务器的安全策略,并注册自定义的 Password Grant 支持
     */
    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    open fun authorizationServerSecurityFilterChain(
        http: HttpSecurity,
        oAuth2PasswordAuthenticationProvider: OAuth2PasswordAuthenticationProvider,
        oAuth2TokenExchangeAuthenticationProvider: OAuth2TokenExchangeAuthenticationProvider,
        oAuth2DeviceCodeAuthenticationProvider: org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationProvider,
        tenantAwareProviderCustomizer: net.uiam.protocol.oidc.authentication.TenantAwareProviderCustomizer,
        registeredClientRepository: org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository,
        applicationSecretReader: net.uiam.protocol.oidc.repository.ApplicationSecretReader,
        authorizationService: org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService,
        oidcProtocolProperties: OidcProtocolProperties,
        revokerProvider: ObjectProvider<net.uiam.authn.service.OidcLogoutTokenRevoker>,
        auditServiceProvider: ObjectProvider<net.uiam.audit.service.IAuditLogService>,
        authorizationServerSettings: AuthorizationServerSettings,
        tenantStatusGuard: net.uiam.core.service.security.TenantStatusGuard,
        @org.springframework.beans.factory.annotation.Value("\${uiam.portal.base-url:http://localhost:3003}") portalBaseUrl: String,
        @org.springframework.beans.factory.annotation.Qualifier("handlerExceptionResolver") exceptionResolvers: ObjectProvider<org.springframework.web.servlet.HandlerExceptionResolver>,
    ): SecurityFilterChain {
        // 006：端点审计 recorder（filter 型端点走不了 @Audited；无审计装配时静默降级）
        val auditRecorder = net.uiam.protocol.oidc.audit.OidcEndpointAuditRecorder(auditServiceProvider)
        // SAS 7 的 OidcLogoutAuthenticationProvider 构造要求非空 SessionRegistry；
        // 无状态架构下仅提供纯内存 SessionRegistryImpl 共享对象，绝不注册任何 HttpSession 监听器。
        http.setSharedObject(
            org.springframework.security.core.session.SessionRegistry::class.java,
            org.springframework.security.core.session.SessionRegistryImpl()
        )

        val authorizationServerConfigurer = OAuth2AuthorizationServerConfigurer()

        // 配置 Password Grant 支持
        val passwordAuthenticationConverter = OAuth2PasswordAuthenticationConverter()
        // 配置 Token Exchange (RFC 8693) 支持
        val tokenExchangeAuthenticationConverter = OAuth2TokenExchangeAuthenticationConverter()
        // 092：设备码 grant（RFC 8628）——SAS 7 token 端点默认不注册 device provider，
        // discovery 已声明 device_code，此处显式接上（轮询 → authorization_pending/换 token）
        val deviceCodeAuthenticationConverter =
            org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2DeviceCodeAuthenticationConverter()

        val portalBase = portalBaseUrl.trimEnd('/')

        http
            .securityMatcher(
                org.springframework.security.web.util.matcher.OrRequestMatcher(
                    org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher.withDefaults().matcher("/oidc/**"),
                    org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher.withDefaults().matcher("/.well-known/**"),
                )
            )
            .with(authorizationServerConfigurer, Customizer { authorizationServer ->
                authorizationServer
                    .clientAuthentication { clientAuthentication ->
                        // 025：SAS 默认链已含 JwtClientAssertion 转换/校验（client_assertion →
                        // private_key_jwt/client_secret_jwt），但其解码器对 private_key_jwt 只会
                        // 按 ClientSettings.jwkSetUrl 出网拉公钥；uiam 公钥登记在库，替换为钉扎解码器
                        clientAuthentication.authenticationProviders { providers ->
                            providers.filterIsInstance<
                                org.springframework.security.oauth2.server.authorization.authentication.JwtClientAssertionAuthenticationProvider
                                >().forEach { provider ->
                                provider.setJwtDecoderFactory(
                                    net.uiam.protocol.oidc.authentication.UiamJwtClientAssertionDecoderFactory()
                                )
                            }
                            // 023：多候选 secret 认证插到首位（ACTIVE 未命中再试 GRACE 候选，
                            // 双密钥轮换窗口内旧 secret 仍可认证）；命中即短路，SAS 默认单值 provider 不再触达
                            providers.add(
                                0,
                                net.uiam.protocol.oidc.authentication.UiamClientSecretAuthenticationProvider(
                                    registeredClientRepository,
                                    applicationSecretReader
                                )
                            )
                        }
                    }
                    .tokenEndpoint { tokenEndpoint ->
                        tokenEndpoint
                            .accessTokenRequestConverter(passwordAuthenticationConverter)
                            .authenticationProvider(oAuth2PasswordAuthenticationProvider)
                            .accessTokenRequestConverter(tokenExchangeAuthenticationConverter)
                            .authenticationProvider(oAuth2TokenExchangeAuthenticationProvider)
                            .accessTokenRequestConverter(deviceCodeAuthenticationConverter)
                            .authenticationProvider(oAuth2DeviceCodeAuthenticationProvider)
                            // 062：SAS 默认 client_credentials / refresh_token provider
                            // 不感知租户状态——原地包一层租户守卫（停用/过期 → invalid_grant）
                            .authenticationProviders { providers ->
                                tenantAwareProviderCustomizer.decorate(providers)
                            }
                    }
                    .oidc { oidc ->
                        // 006：end_session 撤销联动 + 端点审计——默认 handler 失效会话+回跳后，
                        // 按 id_token_hint 撤销对应 access/refresh（开关：uiam.protocol.oidc.logout.revoke-tokens-on-hint）
                        oidc.logoutEndpoint { endpoint ->
                            endpoint.logoutResponseHandler(
                                net.uiam.protocol.oidc.audit.AuditingLogoutSuccessHandler(
                                    delegate = net.uiam.protocol.oidc.authentication.UiamOidcLogoutSuccessHandler(
                                        delegate = org.springframework.security.oauth2.server.authorization.oidc.web.authentication
                                            .OidcLogoutAuthenticationSuccessHandler(),
                                        revoker = revokerProvider.getIfAvailable()
                                            ?: net.uiam.authn.service.OidcLogoutTokenRevoker.NOOP,
                                        authorizationService = authorizationService,
                                        revokeEnabled = oidcProtocolProperties.logout.revokeTokensOnHint,
                                        fallbackRedirectUrl = "$portalBase/login?logged_out=1",
                                    ),
                                    recorder = auditRecorder
                                )
                            )
                            endpoint.errorResponseHandler(
                                net.uiam.protocol.oidc.audit.AuditingLogoutFailureHandler(
                                    // SAS 默认失败语义：400（等价内联，SS7 无现成常返 handler 类）
                                    delegate = org.springframework.security.web.authentication.AuthenticationFailureHandler { _, response, _ ->
                                        response.sendError(400)
                                    },
                                    recorder = auditRecorder
                                )
                            )
                        }
                    }
                    // 006：/oidc/revoke 审计（黑名单联动由 UiamOAuth2AuthorizationService 036 落地）
                    .tokenRevocationEndpoint { endpoint ->
                        endpoint.revocationResponseHandler(
                            net.uiam.protocol.oidc.audit.AuditingRevocationSuccessHandler(
                                // RFC 7009 成功语义：200（SAS 默认同款，等价内联）
                                delegate = org.springframework.security.web.authentication.AuthenticationSuccessHandler { _, response, _ ->
                                    response.status = 200
                                },
                                recorder = auditRecorder
                            )
                        )
                    }
            })

        // S091：根路径 well-known 元数据注入——SAS 自带的 /.well-known/oauth-authorization-server
        // 与 /.well-known/openid-configuration 不含 registration_endpoint，且 Codex/rmcp 的发现
        // 序列只探测这两个根路径 URL（不回退 /v1 路径）。SAS 元数据端点 filter 经
        // addFilterBefore(AbstractPreAuthenticatedProcessingFilter) 插入（无注册顺序，不能作锚点）；
        // 本 filter 锚同一类、且在 .with() 之后添加（FilterOrderRegistration 每次 before-插入 order-1，
        // 后插者更靠前），确保先于 SAS 元数据 filter 命中并短路。
        http.addFilterBefore(
            net.uiam.protocol.oidc.metadata.WellKnownMetadataFilter(
                metadataSupplier = {
                    net.uiam.protocol.oidc.metadata.OidcProviderMetadataFactory.build(authorizationServerSettings)
                }
            ),
            org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter::class.java
        )

        // 无状态 /oidc/authorize 网关：必须排在 SAS OAuth2AuthorizationCodeRequestValidatingFilter
        // （注册于 AbstractPreAuthenticatedProcessingFilter 之前）与 OAuth2AuthorizationEndpointFilter 之前，
        // 锚 X509AuthenticationFilter 保证严格先于它们拦截并短路，不落入 SAS 会话/consent 分支。
        http.addFilterBefore(
            net.uiam.protocol.oidc.filter.OidcAuthorizeGatewayFilter(
                registeredClientRepository = registeredClientRepository,
                tenantStatusGuard = tenantStatusGuard,
                portalBaseUrl = portalBase,
                authorizationEndpointUri = authorizationServerSettings.authorizationEndpoint,
                exceptionResolvers = exceptionResolvers,
            ),
            org.springframework.security.web.authentication.preauth.x509.X509AuthenticationFilter::class.java
        )

        // /oidc/device_verify：拆除服务端 HTML 后统一返回 501 not_implemented problem+json
        http.addFilterBefore(
            net.uiam.protocol.oidc.filter.DeviceVerificationNotImplementedFilter(
                endpointUri = authorizationServerSettings.deviceVerificationEndpoint,
                exceptionResolvers = exceptionResolvers,
            ),
            org.springframework.security.web.authentication.preauth.x509.X509AuthenticationFilter::class.java
        )

        // 无状态 SPA 架构（Zero SSR & Zero Cookies）：不创建 HttpSession、不缓存未认证请求、禁用 CSRF
        http.sessionManagement { session ->
            session.sessionCreationPolicy(
                org.springframework.security.config.http.SessionCreationPolicy.STATELESS
            )
        }
        http.requestCache { cache ->
            cache.disable()
        }
        http.csrf { csrf ->
            csrf.disable()
        }
        // OAuth2AuthorizationServerConfigurer.init() 会重新注册 CsrfConfigurer（ignoringRequestMatchers），
        // 在其后摘除 CsrfConfigurer，确保 AS 链彻底无 CsrfFilter / HttpSessionCsrfTokenRepository。
        http.with(StatelessCsrfRemovalConfigurer(), Customizer.withDefaults())

        http.authorizeHttpRequests { authorize ->
            authorize
                // /oidc/authorize 与 /oidc/device_verify 由上方无状态网关过滤器拦截，不触发 HTML 登录挑战
                .requestMatchers("/oidc/authorize", "/oidc/device_verify").permitAll()
                // 其余 AS 端点维持 SAS 自身执法（client 认证过滤器/各 endpoint filter）
                .anyRequest().permitAll()
        }

        return http.build()
    }

    // OAuth2AuthorizationService bean 已移至 OAuth2AuthorizationServiceConfig，支持 JDBC 和 Redis 存储
    // OAuth2AuthorizationConsentService 已移至业务层，使用 @Service 自动注册

    /**
     * RegisteredClientRepository Bean
     *
     * 从 authn_applications 表加载 OAuth2 客户端信息
     *
     * 使用数据库实现，自动验证 status 字段（只返回 status = 1 的客户端）
     */
    @Bean
    open fun registeredClientRepository(
        dsl: org.jooq.DSLContext,
        passwordEncoder: org.springframework.security.crypto.password.PasswordEncoder
    ): org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository {
        return net.uiam.protocol.oidc.repository.UiamRegisteredClientRepository(
            dsl,
            passwordEncoder = passwordEncoder,
            oauth2Properties = oauth2Properties
        )
    }

    /**
     * JWK Source（用于 JWT 编码和解码）
     *
     * ✅ 重要：此 Bean 同时用于 JwtEncoder 和 JwtDecoder，确保使用相同的密钥对
     *
     * 委托 [ApplicationJwkSource]（优先 UIAM Login Client，回退 system-login-client）：
     * 进程内缓存 TTL 300s + ACTIVE/PASSIVE 双 key 发布 + 轮换事件失效（008/077/088）。
     */
    @Bean
    @org.springframework.context.annotation.Primary
    open fun jwkSource(
        applicationJwkSource: ApplicationJwkSource
    ): JWKSource<SecurityContext> {
        return JWKSource { jwkSelector, _ ->
            val jwkSet = applicationJwkSource.getLoginClientJwkSet()

            if (jwkSet.keys.isEmpty()) {
                logger.error("❌ No JWK keys available! JWT signing/verification will fail!")
                logger.error("Please initialize the system first by calling POST /sysv1/system/init")
            }

            jwkSelector.select(jwkSet)
        }
    }

    /**
     * JWT 编码器
     *
     * 使用全局 jwkSource 创建编码器，确保与 decoder 使用相同的密钥
     */
    @Bean
    @org.springframework.context.annotation.Primary
    open fun jwtEncoder(jwkSource: JWKSource<SecurityContext>): JwtEncoder {
        logger.info("JWT Encoder initialized with global JWK Source")
        return org.springframework.security.oauth2.jwt.NimbusJwtEncoder(jwkSource)
    }

    /**
     * JWT 解码器
     *
     * 用于验证和解析 JWT Access Token
     */
    @Bean
    open fun jwtDecoder(jwkSource: JWKSource<SecurityContext>): JwtDecoder {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource)
    }

    /**
     * OAuth2 令牌生成器
     *
     * 用于生成 Access Token, Refresh Token 和 ID Token
     */
    @Bean
    open fun tokenGenerator(
        jwtEncoder: JwtEncoder,
        customizerProvider: ObjectProvider<OAuth2TokenCustomizer<JwtEncodingContext>>
    ): OAuth2TokenGenerator<*> {
        val jwtGenerator = JwtGenerator(jwtEncoder)
        customizerProvider.ifAvailable { customizer ->
            jwtGenerator.setJwtCustomizer(customizer)
        }
        val accessTokenGenerator = OAuth2AccessTokenGenerator()
        val refreshTokenGenerator = OAuth2RefreshTokenGenerator()
        return DelegatingOAuth2TokenGenerator(
            jwtGenerator, accessTokenGenerator, refreshTokenGenerator
        )
    }

    /**
     * 设备码 grant provider（092，RFC 8628）
     *
     * SAS 7 的 token 端点默认 provider 集不含 device_code——discovery 已声明该 grant，
     * 不显式注册则轮询必然 invalid_grant（"有 grant 值、无处理链"）。
     */
    @Bean
    open fun oAuth2DeviceCodeAuthenticationProvider(
        authorizationService: org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService,
        tokenGenerator: OAuth2TokenGenerator<*>
    ): org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationProvider {
        return org.springframework.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationProvider(
            authorizationService, tokenGenerator
        )
    }

    /**
     * 授权服务器设置
     *
     * 配置授权服务器的 Issuer URL 和各个端点的路径
     */
    @Bean
    open fun authorizationServerSettings(): AuthorizationServerSettings {
        return AuthorizationServerSettings.builder()
            .issuer(oauth2Properties.issuerUrl)
            .authorizationEndpoint("/oidc/authorize")
            .tokenEndpoint("/oidc/token")
            .jwkSetEndpoint("/oidc/jwks")
            .tokenIntrospectionEndpoint("/oidc/introspect")
            .tokenRevocationEndpoint("/oidc/revoke")
            .oidcUserInfoEndpoint("/oidc/userinfo")
            .oidcLogoutEndpoint("/oidc/logout")
            // 092：设备授权端点（RFC 8628）。device_verify 暂返回 501 not_implemented（待 Portal SPA /device 接入）
            .deviceAuthorizationEndpoint("/oidc/device_authorization")
            .deviceVerificationEndpoint("/oidc/device_verify")
            .build()
    }

    private class StatelessCsrfRemovalConfigurer :
        org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer<
            StatelessCsrfRemovalConfigurer,
            HttpSecurity
        >() {
        override fun init(http: HttpSecurity) {
            @Suppress("UNCHECKED_CAST")
            val csrfType = org.springframework.security.config.annotation.web.configurers.CsrfConfigurer::class.java
                as Class<org.springframework.security.config.annotation.web.configurers.CsrfConfigurer<HttpSecurity>>
            http.removeConfigurer(csrfType)
        }
    }
}
