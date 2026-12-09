package net.uiam.protocol.storage.impl

import net.uiam.protocol.config.IProtocolConfig
import net.uiam.protocol.enums.ProtocolTypeEnum
import net.uiam.protocol.model.TokenInfo
import net.uiam.protocol.storage.IProtocolStorage
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import java.time.LocalDateTime
import java.util.concurrent.ConcurrentHashMap

/**
 * 内存协议存储实现
 *
 * 使用内存存储协议相关数据，适用于开发和测试环境
 *
 * @author UIAM Team
 */
@Component
class InMemoryProtocolStorage : IProtocolStorage {

    private val logger = LoggerFactory.getLogger(InMemoryProtocolStorage::class.java)
    private val accessTokens = ConcurrentHashMap<String, TokenInfo>()
    private val refreshTokens = ConcurrentHashMap<String, TokenInfo>()
    private val idTokens = ConcurrentHashMap<String, TokenInfo>()
    private val protocolConfigs = ConcurrentHashMap<ProtocolTypeEnum, IProtocolConfig>()

    /** 通用键值（launch state 等，带过期时间；见 IProtocolStorage#storeKeyValue） */
    private data class KeyValueEntry(val value: String, val expiresAt: LocalDateTime)

    private val keyValues = ConcurrentHashMap<String, KeyValueEntry>()

    override fun storeAccessToken(token: String, userId: Long, username: String, expiresAt: LocalDateTime, scope: String?): Boolean {
        accessTokens[token] = TokenInfo(token, userId, username, expiresAt, scope)
        logger.debug("Stored access token for user: {}", username)
        return true
    }

    override fun storeRefreshToken(token: String, userId: Long, username: String, expiresAt: LocalDateTime, scope: String?): Boolean {
        refreshTokens[token] = TokenInfo(token, userId, username, expiresAt, scope)
        logger.debug("Stored refresh token for user: {}", username)
        return true
    }

    override fun storeIdToken(token: String, userId: Long, username: String, expiresAt: LocalDateTime): Boolean {
        idTokens[token] = TokenInfo(token, userId, username, expiresAt)
        logger.debug("Stored ID token for user: {}", username)
        return true
    }

    override fun getAccessTokenInfo(token: String): TokenInfo? {
        val tokenInfo = accessTokens[token]
        if (tokenInfo?.isExpired() == true) {
            accessTokens.remove(token)
            return null
        }
        return tokenInfo
    }

    override fun getRefreshTokenInfo(token: String): TokenInfo? {
        val tokenInfo = refreshTokens[token]
        if (tokenInfo?.isExpired() == true) {
            refreshTokens.remove(token)
            return null
        }
        return tokenInfo
    }

    override fun getIdTokenInfo(token: String): TokenInfo? {
        val tokenInfo = idTokens[token]
        if (tokenInfo?.isExpired() == true) {
            idTokens.remove(token)
            return null
        }
        return tokenInfo
    }

    override fun deleteAccessToken(token: String): Boolean {
        val removed = accessTokens.remove(token)
        logger.debug("Deleted access token: {}", removed != null)
        return removed != null
    }

    override fun deleteRefreshToken(token: String): Boolean {
        val removed = refreshTokens.remove(token)
        logger.debug("Deleted refresh token: {}", removed != null)
        return removed != null
    }

    override fun deleteIdToken(token: String): Boolean {
        val removed = idTokens.remove(token)
        logger.debug("Deleted ID token: {}", removed != null)
        return removed != null
    }

    override fun existsToken(token: String): Boolean {
        return accessTokens.containsKey(token) || refreshTokens.containsKey(token) || idTokens.containsKey(token)
    }

    override fun cleanupExpiredTokens(): Int {
        val now = LocalDateTime.now()
        var cleanedUp = 0

        // 清理过期的访问令牌
        val expiredAccessTokens = accessTokens.filter { it.value.expiresAt.isBefore(now) }
        expiredAccessTokens.forEach { accessTokens.remove(it.key) }
        cleanedUp += expiredAccessTokens.size

        // 清理过期的刷新令牌
        val expiredRefreshTokens = refreshTokens.filter { it.value.expiresAt.isBefore(now) }
        expiredRefreshTokens.forEach { refreshTokens.remove(it.key) }
        cleanedUp += expiredRefreshTokens.size

        // 清理过期的 ID Token
        val expiredIdTokens = idTokens.filter { it.value.expiresAt.isBefore(now) }
        expiredIdTokens.forEach { idTokens.remove(it.key) }
        cleanedUp += expiredIdTokens.size

        logger.debug("Cleaned up {} expired tokens", cleanedUp)
        return cleanedUp
    }

    override fun storeProtocolConfig(config: IProtocolConfig): Boolean {
        protocolConfigs[config.getProtocolTypeEnum()] = config
        logger.debug("Stored protocol config for: {}", config.getProtocolTypeEnum())
        return true
    }

    override fun getProtocolConfig(protocolType: ProtocolTypeEnum): IProtocolConfig? {
        return protocolConfigs[protocolType]
    }

    override fun updateProtocolConfig(config: IProtocolConfig): Boolean {
        protocolConfigs[config.getProtocolTypeEnum()] = config
        logger.debug("Updated protocol config for: {}", config.getProtocolTypeEnum())
        return true
    }

    override fun deleteProtocolConfig(protocolType: ProtocolTypeEnum): Boolean {
        val removed = protocolConfigs.remove(protocolType)
        logger.debug("Deleted protocol config for: {}", protocolType)
        return removed != null
    }

    override fun storeKeyValue(key: String, value: String, ttlSeconds: Long): Boolean {
        keyValues[key] = KeyValueEntry(value, LocalDateTime.now().plusSeconds(ttlSeconds))
        logger.debug("Stored key-value: {}", key)
        return true
    }

    override fun getKeyValue(key: String): String? {
        val entry = keyValues[key] ?: return null
        if (entry.expiresAt.isBefore(LocalDateTime.now())) {
            keyValues.remove(key)
            logger.debug("Removed expired key-value: {}", key)
            return null
        }
        return entry.value
    }

    override fun deleteKeyValue(key: String): Boolean {
        val removed = keyValues.remove(key)
        logger.debug("Deleted key-value: {}", removed != null)
        return removed != null
    }

    override fun initialize() {
        logger.info("Initialized in-memory protocol storage")
    }

    override fun destroy() {
        accessTokens.clear()
        refreshTokens.clear()
        idTokens.clear()
        protocolConfigs.clear()
        keyValues.clear()
        logger.info("Destroyed in-memory protocol storage")
    }

    /**
     * 获取存储的令牌数量
     */
    fun getTokenCount(): Map<String, Int> {
        return mapOf(
            "accessTokenCount" to accessTokens.size,
            "refreshTokenCount" to refreshTokens.size,
            "idTokenCount" to idTokens.size
        )
    }

    /**
     * 清除所有数据
     */
    fun clearAll() {
        accessTokens.clear()
        refreshTokens.clear()
        idTokens.clear()
        protocolConfigs.clear()
        keyValues.clear()
        logger.debug("Cleared all stored data")
    }
}
