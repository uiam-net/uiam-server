package net.uiam.authn.service.impl

import net.uiam.protocol.oidc.domain.entity.OAuth2AuthorizationEntity
import net.uiam.authn.repository.OAuth2Repository
import org.slf4j.LoggerFactory
import org.springframework.security.jackson.SecurityJacksonModules
import org.springframework.security.oauth2.core.*
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.core.oidc.OidcIdToken
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.util.StringUtils
import tools.jackson.core.type.TypeReference
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper
import tools.jackson.databind.jsontype.BasicPolymorphicTypeValidator
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneId

/**
 * UIAM JDBC OAuth2 授权服务实现
 *
 * 使用 jOOQ (OAuth2Repository) 直接持久化到数据库
 * 支持 BIGINT ID 类型
 *
 * 注意：此类不由 @Service 自动注册为 Bean，而是通过 OAuth2AuthorizationServiceConfig 配置类
 * 根据条件创建（JDBC 或 Redis 存储），避免 Bean 冲突
 *
 * @author UIAM Team
 */
// @Service - 已移除，由配置类 OAuth2AuthorizationServiceConfig 负责创建 Bean
open class UiamOAuth2AuthorizationService(
    private val oAuth2Store: OAuth2Repository,
    private val registeredClientRepository: RegisteredClientRepository,
    // 036：/oidc/revoke（RFC 7009）经 SAS 走 remove()——只删授权记录不写黑名单的话，
    // 资源侧本地验签（只查 Redis 黑名单）在 token exp 前依然放行，"撤了等于没撤"。
    private val tokenBlacklistService: net.uiam.authn.service.ITokenBlacklistService? = null
) : OAuth2AuthorizationService {

    private val logger = LoggerFactory.getLogger(UiamOAuth2AuthorizationService::class.java)

    // Jackson 3（tools.jackson）：java.time 内建无需模块；Kotlin 模块经 ServiceLoader 由
    // findAndAddModules 注册。SecurityJacksonModules.getModules 负责注册各 Security/SAS
    // Jackson 3 模块并开启默认类型化（NON_FINAL + @class）；传入的 PTV builder 会与安全
    // 白名单合并——登录流程把 Long 型 user_id 放进 Authentication.details，序列化形态为
    // ["java.lang.Long", ...]，安全默认白名单不含 java.lang 包，必须显式放行才能读回。
    // SAS 在 classpath 时 OAuth2AuthorizationServerJacksonModule 已含于 getModules，勿重复注册。
    private val objectMapper: ObjectMapper = JsonMapper.builder()
        .findAndAddModules()
        .addModules(
            // 多态白名单：授权记录 attributes 里是 SAS/ Spring Security / uiam 的强类型
            // （Principal=Uiam/CustomUserDetails、OAuth2AuthorizationRequest、token 元数据）。
            // 曾只放行 "java.lang."——introspect / refresh_token 反序列化 Principal 时
            // InvalidTypeIdException 500（2026-09-18 RFC 8707 实况验证发现，平台级回归）。
            SecurityJacksonModules.getModules(
                UiamOAuth2AuthorizationService::class.java.classLoader,
                BasicPolymorphicTypeValidator.builder()
                    .allowIfSubType("java.")
                    .allowIfSubType("org.springframework.")
                    .allowIfSubType("net.uiam.")
            )
        )
        .build()

    override fun save(authorization: OAuth2Authorization) {
        val existingId = resolveEntityId(authorization)
        val entity = toEntity(authorization)

        if (existingId == null) {
            oAuth2Store.insertAuthz(entity)
            logger.debug(
                "Inserted OAuth2Authorization: requestedId={}, generatedId={}, generatedUuid={}, registeredClientId={}, principalName={}",
                authorization.id,
                entity.id,
                entity.uuid,
                entity.registeredClientId,
                entity.principalName
            )
        } else {
            val existingEntity = oAuth2Store.findAuthzById(existingId)
                ?: throw IllegalStateException("OAuth2Authorization 不存在: $existingId")
            entity.id = existingEntity.id
            entity.uuid = existingEntity.uuid
            oAuth2Store.updateAuthz(entity)
            logger.debug(
                "Updated OAuth2Authorization: id={}, uuid={}, registeredClientId={}, principalName={}",
                entity.id,
                entity.uuid,
                entity.registeredClientId,
                entity.principalName
            )
        }
    }

    override fun remove(authorization: OAuth2Authorization) {
        val authorizationId = resolveEntityId(authorization) ?: return
        // 036：撤销时把 access token 的 jti 写黑名单——授权记录删除只断 refresh/introspect，
        // 本地验签通道靠黑名单立即 401（无 jti 的历史 token 仅删记录，自然过期兜底）
        blacklistOnRemove(authorization)
        oAuth2Store.deleteAuthzById(authorizationId)
        logger.debug("Removed OAuth2Authorization: id={}", authorizationId)
    }

    /** 解析被撤销授权的 access token，jti + 剩余期写黑名单；失败不阻断删除 */
    private fun blacklistOnRemove(authorization: OAuth2Authorization) {
        val blacklist = tokenBlacklistService ?: return
        val tokenValue = authorization.getToken(OAuth2AccessToken::class.java)?.token?.tokenValue
            ?: authorization.accessToken?.token?.tokenValue
        if (tokenValue.isNullOrBlank()) return
        runCatching {
            val claims = com.nimbusds.jwt.JWTParser.parse(tokenValue).jwtClaimsSet
            val jti = claims.getClaim("jti")?.toString() ?: return
            val ttl = claims.expirationTime?.toInstant()?.let { exp ->
                java.time.Duration.between(Instant.now(), exp).takeIf { !it.isNegative }
            }
            blacklist.addToBlacklist(jti, "revoke", ttl)
        }.onFailure { logger.debug("skip blacklist on remove (not a parseable JWT): {}", it.message) }
    }

    override fun findById(id: String): OAuth2Authorization? {
        oAuth2Store.findAuthzByUuid(id)?.let(::toAuthorization)?.let { return it }

        val authorizationId = id.toLongOrNull() ?: return null
        return oAuth2Store.findAuthzById(authorizationId)?.let(::toAuthorization)
    }

    override fun findByToken(token: String, tokenType: OAuth2TokenType?): OAuth2Authorization? {
        if (!StringUtils.hasText(token)) {
            return null
        }

        val entity = when (tokenType?.value) {
            null -> findByAnyToken(token)
            OAuth2ParameterNames.STATE -> oAuth2Store.findAuthzByState(token)
            OAuth2ParameterNames.CODE -> oAuth2Store.findAuthzByAuthorizationCodeValue(token)
            OAuth2TokenType.ACCESS_TOKEN.value,
            OAuth2ParameterNames.ACCESS_TOKEN -> oAuth2Store.findAuthzByAccessTokenValue(token)

            OidcParameterNames.ID_TOKEN -> oAuth2Store.findAuthzByOidcIdTokenValue(token)
            OAuth2TokenType.REFRESH_TOKEN.value,
            OAuth2ParameterNames.REFRESH_TOKEN -> oAuth2Store.findAuthzByRefreshTokenValue(token)

            OAuth2ParameterNames.USER_CODE -> oAuth2Store.findAuthzByUserCodeValue(token)
            OAuth2ParameterNames.DEVICE_CODE -> oAuth2Store.findAuthzByDeviceCodeValue(token)
            else -> null
        }

        return entity?.let(::toAuthorization)
    }

    private fun resolveEntityId(authorization: OAuth2Authorization): Long? {
        oAuth2Store.findAuthzByUuid(authorization.id)?.id?.let { return it }

        authorization.id.toLongOrNull()?.let { numericId ->
            oAuth2Store.findAuthzById(numericId)?.let { return it.id }
        }

        authorization.getToken(OAuth2AuthorizationCode::class.java)?.token?.tokenValue?.let { tokenValue ->
            oAuth2Store.findAuthzByAuthorizationCodeValue(tokenValue)?.id?.let { return it }
        }
        authorization.getToken(OAuth2AccessToken::class.java)?.token?.tokenValue?.let { tokenValue ->
            oAuth2Store.findAuthzByAccessTokenValue(tokenValue)?.id?.let { return it }
        }
        authorization.getToken(OidcIdToken::class.java)?.token?.tokenValue?.let { tokenValue ->
            oAuth2Store.findAuthzByOidcIdTokenValue(tokenValue)?.id?.let { return it }
        }
        authorization.getToken(OAuth2RefreshToken::class.java)?.token?.tokenValue?.let { tokenValue ->
            oAuth2Store.findAuthzByRefreshTokenValue(tokenValue)?.id?.let { return it }
        }
        authorization.getToken(OAuth2UserCode::class.java)?.token?.tokenValue?.let { tokenValue ->
            oAuth2Store.findAuthzByUserCodeValue(tokenValue)?.id?.let { return it }
        }
        authorization.getToken(OAuth2DeviceCode::class.java)?.token?.tokenValue?.let { tokenValue ->
            oAuth2Store.findAuthzByDeviceCodeValue(tokenValue)?.id?.let { return it }
        }
        authorization.getAttribute<String>(OAuth2ParameterNames.STATE)?.let { state ->
            oAuth2Store.findAuthzByState(state)?.id?.let { return it }
        }

        return null
    }

    private fun findByAnyToken(token: String): OAuth2AuthorizationEntity? {
        return oAuth2Store.findAuthzByState(token)
            ?: oAuth2Store.findAuthzByAuthorizationCodeValue(token)
            ?: oAuth2Store.findAuthzByAccessTokenValue(token)
            ?: oAuth2Store.findAuthzByOidcIdTokenValue(token)
            ?: oAuth2Store.findAuthzByRefreshTokenValue(token)
            ?: oAuth2Store.findAuthzByUserCodeValue(token)
            ?: oAuth2Store.findAuthzByDeviceCodeValue(token)
    }

    private fun toEntity(authorization: OAuth2Authorization): OAuth2AuthorizationEntity {
        val entity = OAuth2AuthorizationEntity(
            uuid = authorization.id.takeIf { !it.isNullOrBlank() },
            registeredClientId = authorization.registeredClientId,
            principalName = authorization.principalName,
            authorizationGrantType = authorization.authorizationGrantType.value,
            authorizedScopes = writeDelimitedString(authorization.authorizedScopes),
            attributes = writeMap(authorization.attributes),
            state = authorization.getAttribute(OAuth2ParameterNames.STATE)
        )

        authorization.getToken(OAuth2AuthorizationCode::class.java)?.let { token ->
            entity.authorizationCodeValue = token.token.tokenValue
            entity.authorizationCodeIssuedAt = toLocalDateTime(token.token.issuedAt)
            entity.authorizationCodeExpiresAt = toLocalDateTime(token.token.expiresAt)
            entity.authorizationCodeMetadata = writeMap(token.metadata)
        }

        authorization.getToken(OAuth2AccessToken::class.java)?.let { token ->
            entity.accessTokenValue = token.token.tokenValue
            entity.accessTokenIssuedAt = toLocalDateTime(token.token.issuedAt)
            entity.accessTokenExpiresAt = toLocalDateTime(token.token.expiresAt)
            entity.accessTokenMetadata = writeMap(token.metadata)
            entity.accessTokenType = token.token.tokenType.value
            entity.accessTokenScopes = writeDelimitedString(token.token.scopes)
        }

        authorization.getToken(OidcIdToken::class.java)?.let { token ->
            entity.oidcIdTokenValue = token.token.tokenValue
            entity.oidcIdTokenIssuedAt = toLocalDateTime(token.token.issuedAt)
            entity.oidcIdTokenExpiresAt = toLocalDateTime(token.token.expiresAt)
            entity.oidcIdTokenMetadata = writeMap(token.metadata)
        }

        authorization.getToken(OAuth2RefreshToken::class.java)?.let { token ->
            entity.refreshTokenValue = token.token.tokenValue
            entity.refreshTokenIssuedAt = toLocalDateTime(token.token.issuedAt)
            entity.refreshTokenExpiresAt = toLocalDateTime(token.token.expiresAt)
            entity.refreshTokenMetadata = writeMap(token.metadata)
        }

        authorization.getToken(OAuth2UserCode::class.java)?.let { token ->
            entity.userCodeValue = token.token.tokenValue
            entity.userCodeIssuedAt = toLocalDateTime(token.token.issuedAt)
            entity.userCodeExpiresAt = toLocalDateTime(token.token.expiresAt)
            entity.userCodeMetadata = writeMap(token.metadata)
        }

        authorization.getToken(OAuth2DeviceCode::class.java)?.let { token ->
            entity.deviceCodeValue = token.token.tokenValue
            entity.deviceCodeIssuedAt = toLocalDateTime(token.token.issuedAt)
            entity.deviceCodeExpiresAt = toLocalDateTime(token.token.expiresAt)
            entity.deviceCodeMetadata = writeMap(token.metadata)
        }

        return entity
    }

    private fun toAuthorization(entity: OAuth2AuthorizationEntity): OAuth2Authorization? {
        val registeredClientId = entity.registeredClientId ?: return null
        val registeredClient = registeredClientRepository.findById(registeredClientId)
            ?: return null

        val builder = OAuth2Authorization.withRegisteredClient(registeredClient)
            .id(entity.uuid ?: entity.id?.toString() ?: return null)
            .principalName(entity.principalName ?: return null)
            .authorizationGrantType(AuthorizationGrantType(entity.authorizationGrantType ?: return null))
            .authorizedScopes(readDelimitedSet(entity.authorizedScopes))
            .attributes { attributes -> attributes.putAll(readMap(entity.attributes)) }

        entity.state?.let { state ->
            builder.attribute(OAuth2ParameterNames.STATE, state)
        }

        entity.authorizationCodeValue?.let { tokenValue ->
            val issuedAt = toInstant(entity.authorizationCodeIssuedAt)
            val expiresAt = toInstant(entity.authorizationCodeExpiresAt)
            val resolvedExpiresAt = expiresAt ?: issuedAt ?: Instant.now()
            val resolvedIssuedAt = issuedAt ?: resolvedExpiresAt
            val authorizationCode = OAuth2AuthorizationCode(
                tokenValue,
                resolvedIssuedAt,
                resolvedExpiresAt
            )
            builder.token(authorizationCode) { metadata ->
                metadata.putAll(readMap(entity.authorizationCodeMetadata))
            }
        }

        entity.accessTokenValue?.let { tokenValue ->
            val accessToken = OAuth2AccessToken(
                resolveAccessTokenType(entity.accessTokenType),
                tokenValue,
                toInstant(entity.accessTokenIssuedAt),
                toInstant(entity.accessTokenExpiresAt),
                readDelimitedSet(entity.accessTokenScopes)
            )
            builder.token(accessToken) { metadata ->
                metadata.putAll(readMap(entity.accessTokenMetadata))
            }
        }

        entity.oidcIdTokenValue?.let { tokenValue ->
            val metadata = readMap(entity.oidcIdTokenMetadata).toMutableMap()

            @Suppress("UNCHECKED_CAST")
            val claims = (metadata[OAuth2Authorization.Token.CLAIMS_METADATA_NAME] as? Map<String, Any>)
                ?: emptyMap()
            // OidcIdToken 构造器断言 claims 非空；存量行可能没有 claims metadata
            // （写侧修复前落库），跳过重建，仅以 access/refresh token 继续加载授权
            if (claims.isEmpty()) {
                logger.warn(
                    "Skipping OidcIdToken without claims metadata (legacy row): authorizationId={}",
                    entity.id
                )
            } else {
                val idToken = OidcIdToken(
                    tokenValue,
                    toInstant(entity.oidcIdTokenIssuedAt),
                    toInstant(entity.oidcIdTokenExpiresAt),
                    claims
                )
                builder.token(idToken) { currentMetadata ->
                    currentMetadata.putAll(metadata)
                }
            }
        }

        entity.refreshTokenValue?.let { tokenValue ->
            val refreshToken = OAuth2RefreshToken(
                tokenValue,
                toInstant(entity.refreshTokenIssuedAt),
                toInstant(entity.refreshTokenExpiresAt)
            )
            builder.token(refreshToken) { metadata ->
                metadata.putAll(readMap(entity.refreshTokenMetadata))
            }
        }

        entity.userCodeValue?.let { tokenValue ->
            val userCode = OAuth2UserCode(
                tokenValue,
                toInstant(entity.userCodeIssuedAt) ?: Instant.now(),
                toInstant(entity.userCodeExpiresAt) ?: Instant.now()
            )
            builder.token(userCode) { metadata ->
                metadata.putAll(readMap(entity.userCodeMetadata))
            }
        }

        entity.deviceCodeValue?.let { tokenValue ->
            val deviceCode = OAuth2DeviceCode(
                tokenValue,
                toInstant(entity.deviceCodeIssuedAt) ?: Instant.now(),
                toInstant(entity.deviceCodeExpiresAt) ?: Instant.now()
            )
            builder.token(deviceCode) { metadata ->
                metadata.putAll(readMap(entity.deviceCodeMetadata))
            }
        }

        return builder.build()
    }

    private fun writeDelimitedString(values: Set<String>?): String? {
        return values?.takeIf { it.isNotEmpty() }?.joinToString(",")
    }

    private fun readDelimitedSet(value: String?): Set<String> {
        if (!StringUtils.hasText(value)) {
            return emptySet()
        }
        return StringUtils.commaDelimitedListToSet(value)
    }

    private fun writeMap(value: Map<String, Any>?): String? {
        if (value.isNullOrEmpty()) {
            return null
        }
        return objectMapper.writeValueAsString(value)
    }

    private fun readMap(value: String?): Map<String, Any> {
        if (!StringUtils.hasText(value)) {
            return emptyMap()
        }
        return objectMapper.readValue(value, object : TypeReference<Map<String, Any>>() {})
    }

    private fun resolveAccessTokenType(tokenType: String?): OAuth2AccessToken.TokenType {
        return if (OAuth2AccessToken.TokenType.DPOP.value.equals(tokenType, ignoreCase = true)) {
            OAuth2AccessToken.TokenType.DPOP
        } else {
            OAuth2AccessToken.TokenType.BEARER
        }
    }

    private fun toLocalDateTime(instant: Instant?): LocalDateTime? {
        return instant?.atZone(ZoneId.systemDefault())?.toLocalDateTime()
    }

    private fun toInstant(localDateTime: LocalDateTime?): Instant? {
        return localDateTime?.atZone(ZoneId.systemDefault())?.toInstant()
    }
}
