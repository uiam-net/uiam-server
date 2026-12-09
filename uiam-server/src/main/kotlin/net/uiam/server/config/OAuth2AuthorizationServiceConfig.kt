package net.uiam.server.config

import net.uiam.authn.repository.OAuth2Repository
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.authn.service.impl.RedisOAuth2AuthorizationServiceImpl
import net.uiam.authn.service.impl.UiamOAuth2AuthorizationService
import org.slf4j.LoggerFactory
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.context.annotation.Bean
import net.uiam.protocol.oidc.service.SessionTrackingAuthorizationServiceDecorator
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Primary
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository

/**
 * OAuth2 授权服务配置
 *
 * 根据配置选择使用 JDBC 或 Redis 存储授权信息
 *
 * JDBC 实现：UiamOAuth2AuthorizationService（业务层）
 * Redis 实现：RedisOAuth2AuthorizationServiceImpl（业务层）
 *
 * @author UIAM Team
 */
@Configuration
open class OAuth2AuthorizationServiceConfig {

    private val logger = LoggerFactory.getLogger(OAuth2AuthorizationServiceConfig::class.java)

    /**
     * JDBC 存储的授权服务（默认）
     *
     * 当 uiam.oauth2.token-storage-type=jdbc 或未配置时使用
     * 直接操作数据库表
     */
    @Bean
    @Primary
    @ConditionalOnProperty(
        prefix = "uiam.oauth2",
        name = ["token-storage-type"],
        havingValue = "jdbc",
        matchIfMissing = true
    )
    open fun jdbcAuthorizationService(
        oAuth2Store: OAuth2Repository,
        registeredClientRepository: RegisteredClientRepository,
        tokenBlacklistService: ITokenBlacklistService
    ): OAuth2AuthorizationService {
        logger.info("Using JDBC OAuth2AuthorizationService for token storage")
        // 006：装饰——授权码记录落库时打上 op_session_id（id_token sid 的数据源）。
        // 在构造处包裹而非另立 @Primary bean：避免与存储 bean 双 primary 冲突/自注入循环
        return SessionTrackingAuthorizationServiceDecorator(
            UiamOAuth2AuthorizationService(oAuth2Store, registeredClientRepository, tokenBlacklistService)
        )
    }

    /**
     * Redis 存储的授权服务
     *
     * 当 uiam.oauth2.token-storage-type=redis 时使用
     */
    @Bean
    @Primary
    @ConditionalOnProperty(
        prefix = "uiam.oauth2",
        name = ["token-storage-type"],
        havingValue = "redis"
    )
    open fun redisAuthorizationService(
        redisTemplate: RedisTemplate<String, String>,
        registeredClientRepository: RegisteredClientRepository
    ): OAuth2AuthorizationService {
        logger.info("Using Redis OAuth2AuthorizationService for token storage")
        // 注意：业务层实现会内部创建 ObjectMapper（包含 KotlinModule）
        // 006：同 JDBC 路径——装饰 op_session_id（见上）
        return SessionTrackingAuthorizationServiceDecorator(
            RedisOAuth2AuthorizationServiceImpl(redisTemplate, registeredClientRepository)
        )
    }
}
