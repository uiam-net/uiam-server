package net.uiam.authn.service.impl

import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.security.jackson.SecurityJacksonModules
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.core.OAuth2DeviceCode
import org.springframework.security.oauth2.core.OAuth2RefreshToken
import org.springframework.security.oauth2.core.OAuth2UserCode
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames
import org.springframework.security.oauth2.core.oidc.OidcIdToken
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
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant

/**
 * 基于 Redis 的 OAuth2 授权存储服务
 *
 * 使用 Redis Hash 结构存储授权信息，支持通过多种方式查询：
 * - 授权 ID
 * - 访问令牌
 * - 刷新令牌
 * - 授权码
 * - State
 *
 * Redis Key 设计：
 * - oauth2:authorization:{id} - 主存储（Hash）
 * - oauth2:authorization:access_token:{hash} - 访问令牌索引
 * - oauth2:authorization:refresh_token:{hash} - 刷新令牌索引
 * - oauth2:authorization:code:{hash} - 授权码索引
 * - oauth2:authorization:state:{hash} - State 索引
 *
 * @author UIAM Team
 */
open class RedisOAuth2AuthorizationServiceImpl(
    private val redisTemplate: RedisTemplate<String, String>,
    private val registeredClientRepository: RegisteredClientRepository
) : OAuth2AuthorizationService {

    private val logger = LoggerFactory.getLogger(RedisOAuth2AuthorizationServiceImpl::class.java)

    // 与 UiamOAuth2AuthorizationService 同款 Jackson 3 + SecurityJacksonModules 配置：
    // 放行 java./org.springframework./net.uiam.，保证 Principal（OidcUserPrincipal）、
    // OAuth2AuthorizationRequest 与 Authentication.details 完整往返。
    private val objectMapper: ObjectMapper = JsonMapper.builder()
        .findAndAddModules()
        .addModules(
            SecurityJacksonModules.getModules(
                RedisOAuth2AuthorizationServiceImpl::class.java.classLoader,
                BasicPolymorphicTypeValidator.builder()
                    .allowIfSubType("java.")
                    .allowIfSubType("org.springframework.")
                    .allowIfSubType("net.uiam.")
            )
        )
        .build()

    companion object {
        private const val KEY_PREFIX = "oauth2:authorization:"
        private const val ACCESS_TOKEN_INDEX = "access_token:"
        private const val REFRESH_TOKEN_INDEX = "refresh_token:"
        private const val CODE_INDEX = "code:"
        private const val STATE_INDEX = "state:"
        private const val DEVICE_CODE_INDEX = "device_code:"
        private const val USER_CODE_INDEX = "user_code:"

        // 默认过期时间（7天）
        private val DEFAULT_TTL = Duration.ofDays(7)
    }

    override fun save(authorization: OAuth2Authorization) {
        val id = authorization.id
        val key = buildKey(id)

        logger.debug("Saving OAuth2Authorization: id={}, principalName={}", id, authorization.principalName)

        try {
            // 序列化授权数据
            val authorizationData = serializeAuthorization(authorization)

            // 存储主数据
            redisTemplate.opsForHash<String, String>().putAll(key, authorizationData)

            // 计算 TTL
            val ttl = calculateTtl(authorization)
            redisTemplate.expire(key, ttl)

            // 创建索引
            createIndexes(authorization, id, ttl)

            logger.debug("OAuth2Authorization saved successfully: id={}", id)
        } catch (e: Exception) {
            logger.error("Failed to save OAuth2Authorization: id={}", id, e)
            throw e
        }
    }

    override fun remove(authorization: OAuth2Authorization) {
        val id = authorization.id
        val key = buildKey(id)

        logger.debug("Removing OAuth2Authorization: id={}", id)

        try {
            // 删除索引
            removeIndexes(authorization)

            // 删除主数据
            redisTemplate.delete(key)

            logger.debug("OAuth2Authorization removed successfully: id={}", id)
        } catch (e: Exception) {
            logger.error("Failed to remove OAuth2Authorization: id={}", id, e)
            throw e
        }
    }

    override fun findById(id: String): OAuth2Authorization? {
        val key = buildKey(id)
        return loadAuthorization(key)
    }

    override fun findByToken(token: String, tokenType: OAuth2TokenType?): OAuth2Authorization? {
        if (!StringUtils.hasText(token)) {
            return null
        }
        logger.debug("Finding OAuth2Authorization by token, tokenType={}", tokenType?.value)

        val tokenHash = hashToken(token)

        // 如果指定了 token 类型，只在对应索引中查找
        if (tokenType != null) {
            val indexKey = when (tokenType.value) {
                OAuth2ParameterNames.STATE -> buildIndexKey(STATE_INDEX, tokenHash)
                OAuth2ParameterNames.CODE -> buildIndexKey(CODE_INDEX, tokenHash)
                OAuth2ParameterNames.ACCESS_TOKEN, OAuth2TokenType.ACCESS_TOKEN.value ->
                    buildIndexKey(ACCESS_TOKEN_INDEX, tokenHash)

                OAuth2ParameterNames.REFRESH_TOKEN, OAuth2TokenType.REFRESH_TOKEN.value ->
                    buildIndexKey(REFRESH_TOKEN_INDEX, tokenHash)

                OAuth2ParameterNames.DEVICE_CODE -> buildIndexKey(DEVICE_CODE_INDEX, tokenHash)
                OAuth2ParameterNames.USER_CODE -> buildIndexKey(USER_CODE_INDEX, tokenHash)
                else -> null
            }

            if (indexKey != null) {
                val authorizationId = redisTemplate.opsForValue().get(indexKey)
                if (authorizationId != null) {
                    return findById(authorizationId)
                }
            }
            return null
        }

        // 如果没有指定类型，依次在各个索引中查找
        val indexPrefixes = listOf(
            ACCESS_TOKEN_INDEX,
            REFRESH_TOKEN_INDEX,
            CODE_INDEX,
            STATE_INDEX,
            DEVICE_CODE_INDEX,
            USER_CODE_INDEX
        )

        for (prefix in indexPrefixes) {
            val indexKey = buildIndexKey(prefix, tokenHash)
            val authorizationId = redisTemplate.opsForValue().get(indexKey)
            if (authorizationId != null) {
                val authorization = findById(authorizationId)
                if (authorization != null) {
                    return authorization
                }
            }
        }

        return null
    }

    /**
     * 序列化授权数据为 Map（与 UiamOAuth2AuthorizationService 同口径）
     */
    private fun serializeAuthorization(authorization: OAuth2Authorization): Map<String, String> {
        val data = mutableMapOf<String, String>()

        data["id"] = authorization.id
        data["registeredClientId"] = authorization.registeredClientId
        data["principalName"] = authorization.principalName
        data["authorizationGrantType"] = authorization.authorizationGrantType.value

        writeDelimitedString(authorization.authorizedScopes)?.let {
            data["authorizedScopes"] = it
        }

        writeMap(authorization.attributes)?.let {
            data["attributes"] = it
        }

        // 序列化 access token
        authorization.getToken(OAuth2AccessToken::class.java)?.let { accessToken ->
            data["accessTokenValue"] = accessToken.token.tokenValue
            data["accessTokenIssuedAt"] = accessToken.token.issuedAt?.toEpochMilli()?.toString() ?: ""
            data["accessTokenExpiresAt"] = accessToken.token.expiresAt?.toEpochMilli()?.toString() ?: ""
            data["accessTokenScopes"] = accessToken.token.scopes.joinToString(",")
            data["accessTokenType"] = accessToken.token.tokenType.value
            writeMap(accessToken.metadata)?.let { data["accessTokenMetadata"] = it }
        }

        // 序列化 refresh token
        authorization.getToken(OAuth2RefreshToken::class.java)?.let { refreshToken ->
            data["refreshTokenValue"] = refreshToken.token.tokenValue
            data["refreshTokenIssuedAt"] = refreshToken.token.issuedAt?.toEpochMilli()?.toString() ?: ""
            data["refreshTokenExpiresAt"] = refreshToken.token.expiresAt?.toEpochMilli()?.toString() ?: ""
            writeMap(refreshToken.metadata)?.let { data["refreshTokenMetadata"] = it }
        }

        // 序列化 authorization code
        authorization.getToken(OAuth2AuthorizationCode::class.java)?.let { code ->
            data["authorizationCodeValue"] = code.token.tokenValue
            data["authorizationCodeIssuedAt"] = code.token.issuedAt?.toEpochMilli()?.toString() ?: ""
            data["authorizationCodeExpiresAt"] = code.token.expiresAt?.toEpochMilli()?.toString() ?: ""
            writeMap(code.metadata)?.let { data["authorizationCodeMetadata"] = it }
        }

        // 序列化 ID token
        authorization.getToken(OidcIdToken::class.java)?.let { idToken ->
            data["idTokenValue"] = idToken.token.tokenValue
            data["idTokenIssuedAt"] = idToken.token.issuedAt?.toEpochMilli()?.toString() ?: ""
            data["idTokenExpiresAt"] = idToken.token.expiresAt?.toEpochMilli()?.toString() ?: ""
            writeMap(idToken.metadata)?.let { data["idTokenMetadata"] = it }
            writeMap(idToken.claims)?.let { data["idTokenClaims"] = it }
        }

        // 序列化 user code
        authorization.getToken(OAuth2UserCode::class.java)?.let { userCode ->
            data["userCodeValue"] = userCode.token.tokenValue
            data["userCodeIssuedAt"] = userCode.token.issuedAt?.toEpochMilli()?.toString() ?: ""
            data["userCodeExpiresAt"] = userCode.token.expiresAt?.toEpochMilli()?.toString() ?: ""
            writeMap(userCode.metadata)?.let { data["userCodeMetadata"] = it }
        }

        // 序列化 device code
        authorization.getToken(OAuth2DeviceCode::class.java)?.let { deviceCode ->
            data["deviceCodeValue"] = deviceCode.token.tokenValue
            data["deviceCodeIssuedAt"] = deviceCode.token.issuedAt?.toEpochMilli()?.toString() ?: ""
            data["deviceCodeExpiresAt"] = deviceCode.token.expiresAt?.toEpochMilli()?.toString() ?: ""
            writeMap(deviceCode.metadata)?.let { data["deviceCodeMetadata"] = it }
        }

        // 序列化 state
        authorization.getAttribute<String>(OAuth2ParameterNames.STATE)?.let { state ->
            data["state"] = state
        }

        return data
    }

    /**
     * 从 Redis 加载授权数据
     */
    private fun loadAuthorization(key: String): OAuth2Authorization? {
        val data = redisTemplate.opsForHash<String, String>().entries(key)
        if (data.isEmpty()) {
            return null
        }

        return try {
            deserializeAuthorization(data)
        } catch (e: Exception) {
            logger.error("Failed to deserialize OAuth2Authorization from key: {}", key, e)
            null
        }
    }

    /**
     * 反序列化授权数据
     */
    private fun deserializeAuthorization(data: Map<String, String>): OAuth2Authorization? {
        val registeredClientId = data["registeredClientId"] ?: return null
        val registeredClient = registeredClientRepository.findById(registeredClientId) ?: return null

        val builder = OAuth2Authorization.withRegisteredClient(registeredClient)
            .id(data["id"] ?: return null)
            .principalName(data["principalName"] ?: return null)
            .authorizationGrantType(
                AuthorizationGrantType(
                    data["authorizationGrantType"] ?: return null
                )
            )
            .authorizedScopes(readDelimitedSet(data["authorizedScopes"]))

        // 反序列化 attributes（与 UiamOAuth2AuthorizationService 同口径）
        data["attributes"]?.let { attributesJson ->
            builder.attributes { attrs -> attrs.putAll(readMap(attributesJson)) }
        }

        // 反序列化 state
        data["state"]?.let { state ->
            builder.attribute(OAuth2ParameterNames.STATE, state)
        }

        // 反序列化 authorization code
        data["authorizationCodeValue"]?.let { tokenValue ->
            val issuedAt = data["authorizationCodeIssuedAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) }
            val expiresAt = data["authorizationCodeExpiresAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) }
            val resolvedExpiresAt = expiresAt ?: issuedAt ?: Instant.now()
            val resolvedIssuedAt = issuedAt ?: resolvedExpiresAt

            val authorizationCode = OAuth2AuthorizationCode(tokenValue, resolvedIssuedAt, resolvedExpiresAt)
            builder.token(authorizationCode) { metadata ->
                metadata.putAll(readMap(data["authorizationCodeMetadata"]))
            }
        }

        // 反序列化 access token
        data["accessTokenValue"]?.let { tokenValue ->
            val issuedAt = data["accessTokenIssuedAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) }
            val expiresAt = data["accessTokenExpiresAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) }
            val scopes = readDelimitedSet(data["accessTokenScopes"])

            val accessToken = OAuth2AccessToken(
                resolveAccessTokenType(data["accessTokenType"]),
                tokenValue,
                issuedAt,
                expiresAt,
                scopes
            )
            builder.token(accessToken) { metadata ->
                metadata.putAll(readMap(data["accessTokenMetadata"]))
            }
        }

        // 反序列化 ID token
        data["idTokenValue"]?.let { tokenValue ->
            val issuedAt = data["idTokenIssuedAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) }
            val expiresAt = data["idTokenExpiresAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) }
            val metadata = readMap(data["idTokenMetadata"]).toMutableMap()

            @Suppress("UNCHECKED_CAST")
            val claims = (metadata[OAuth2Authorization.Token.CLAIMS_METADATA_NAME] as? Map<String, Any>)
                ?: readMap(data["idTokenClaims"])
            if (claims.isEmpty()) {
                logger.warn("Skipping OidcIdToken without claims metadata: authorizationId={}", data["id"])
            } else {
                val idToken = OidcIdToken(tokenValue, issuedAt, expiresAt, claims)
                builder.token(idToken) { currentMetadata ->
                    currentMetadata.putAll(metadata)
                }
            }
        }

        // 反序列化 refresh token
        data["refreshTokenValue"]?.let { tokenValue ->
            val issuedAt = data["refreshTokenIssuedAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) }
            val expiresAt = data["refreshTokenExpiresAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) }

            val refreshToken = OAuth2RefreshToken(tokenValue, issuedAt, expiresAt)
            builder.token(refreshToken) { metadata ->
                metadata.putAll(readMap(data["refreshTokenMetadata"]))
            }
        }

        // 反序列化 user code
        data["userCodeValue"]?.let { tokenValue ->
            val issuedAt = data["userCodeIssuedAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) } ?: Instant.now()
            val expiresAt = data["userCodeExpiresAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) } ?: Instant.now()
            val userCode = OAuth2UserCode(tokenValue, issuedAt, expiresAt)
            builder.token(userCode) { metadata ->
                metadata.putAll(readMap(data["userCodeMetadata"]))
            }
        }

        // 反序列化 device code
        data["deviceCodeValue"]?.let { tokenValue ->
            val issuedAt = data["deviceCodeIssuedAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) } ?: Instant.now()
            val expiresAt = data["deviceCodeExpiresAt"]?.toLongOrNull()?.let { Instant.ofEpochMilli(it) } ?: Instant.now()
            val deviceCode = OAuth2DeviceCode(tokenValue, issuedAt, expiresAt)
            builder.token(deviceCode) { metadata ->
                metadata.putAll(readMap(data["deviceCodeMetadata"]))
            }
        }

        return builder.build()
    }

    /**
     * 创建索引
     */
    private fun createIndexes(authorization: OAuth2Authorization, authorizationId: String, ttl: Duration) {
        authorization.getToken(OAuth2AccessToken::class.java)?.let { accessToken ->
            val indexKey = buildIndexKey(ACCESS_TOKEN_INDEX, hashToken(accessToken.token.tokenValue))
            redisTemplate.opsForValue().set(indexKey, authorizationId, ttl)
        }

        authorization.getToken(OAuth2RefreshToken::class.java)?.let { refreshToken ->
            val indexKey = buildIndexKey(REFRESH_TOKEN_INDEX, hashToken(refreshToken.token.tokenValue))
            redisTemplate.opsForValue().set(indexKey, authorizationId, ttl)
        }

        authorization.getToken(OAuth2AuthorizationCode::class.java)?.let { code ->
            val indexKey = buildIndexKey(CODE_INDEX, hashToken(code.token.tokenValue))
            redisTemplate.opsForValue().set(indexKey, authorizationId, ttl)
        }

        authorization.getToken(OAuth2UserCode::class.java)?.let { userCode ->
            val indexKey = buildIndexKey(USER_CODE_INDEX, hashToken(userCode.token.tokenValue))
            redisTemplate.opsForValue().set(indexKey, authorizationId, ttl)
        }

        authorization.getToken(OAuth2DeviceCode::class.java)?.let { deviceCode ->
            val indexKey = buildIndexKey(DEVICE_CODE_INDEX, hashToken(deviceCode.token.tokenValue))
            redisTemplate.opsForValue().set(indexKey, authorizationId, ttl)
        }

        authorization.getAttribute<String>(OAuth2ParameterNames.STATE)?.let { state ->
            val indexKey = buildIndexKey(STATE_INDEX, hashToken(state))
            redisTemplate.opsForValue().set(indexKey, authorizationId, ttl)
        }
    }

    /**
     * 删除索引
     */
    private fun removeIndexes(authorization: OAuth2Authorization) {
        val keysToDelete = mutableListOf<String>()

        authorization.getToken(OAuth2AccessToken::class.java)?.let { accessToken ->
            keysToDelete.add(buildIndexKey(ACCESS_TOKEN_INDEX, hashToken(accessToken.token.tokenValue)))
        }

        authorization.getToken(OAuth2RefreshToken::class.java)?.let { refreshToken ->
            keysToDelete.add(buildIndexKey(REFRESH_TOKEN_INDEX, hashToken(refreshToken.token.tokenValue)))
        }

        authorization.getToken(OAuth2AuthorizationCode::class.java)?.let { code ->
            keysToDelete.add(buildIndexKey(CODE_INDEX, hashToken(code.token.tokenValue)))
        }

        authorization.getToken(OAuth2UserCode::class.java)?.let { userCode ->
            keysToDelete.add(buildIndexKey(USER_CODE_INDEX, hashToken(userCode.token.tokenValue)))
        }

        authorization.getToken(OAuth2DeviceCode::class.java)?.let { deviceCode ->
            keysToDelete.add(buildIndexKey(DEVICE_CODE_INDEX, hashToken(deviceCode.token.tokenValue)))
        }

        authorization.getAttribute<String>(OAuth2ParameterNames.STATE)?.let { state ->
            keysToDelete.add(buildIndexKey(STATE_INDEX, hashToken(state)))
        }

        if (keysToDelete.isNotEmpty()) {
            redisTemplate.delete(keysToDelete)
        }
    }

    private fun writeDelimitedString(values: Set<String>?): String? =
        values?.takeIf { it.isNotEmpty() }?.joinToString(",")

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

    private fun resolveAccessTokenType(tokenType: String?): OAuth2AccessToken.TokenType =
        if (OAuth2AccessToken.TokenType.DPOP.value.equals(tokenType, ignoreCase = true)) {
            OAuth2AccessToken.TokenType.DPOP
        } else {
            OAuth2AccessToken.TokenType.BEARER
        }

    /**
     * 计算 TTL
     */
    private fun calculateTtl(authorization: OAuth2Authorization): Duration {
        var maxExpiresAt = Instant.now().plus(DEFAULT_TTL)

        authorization.getToken(OAuth2AccessToken::class.java)?.token?.expiresAt?.let {
            if (it.isAfter(maxExpiresAt)) maxExpiresAt = it
        }

        authorization.getToken(OAuth2RefreshToken::class.java)?.token?.expiresAt?.let {
            if (it.isAfter(maxExpiresAt)) maxExpiresAt = it
        }

        return Duration.between(Instant.now(), maxExpiresAt).plusMinutes(5)
    }

    /**
     * 构建主 Key
     */
    private fun buildKey(id: String): String = "$KEY_PREFIX$id"

    /**
     * 构建索引 Key
     */
    private fun buildIndexKey(prefix: String, hash: String): String = "$KEY_PREFIX$prefix$hash"

    /**
     * 对 Token 进行 SHA-256 哈希
     */
    private fun hashToken(token: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val hashBytes = digest.digest(token.toByteArray(StandardCharsets.UTF_8))
        return hashBytes.joinToString("") { "%02x".format(it) }
    }
}
