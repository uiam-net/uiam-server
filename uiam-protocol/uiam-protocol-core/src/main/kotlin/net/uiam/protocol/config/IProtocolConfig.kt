package net.uiam.protocol.config

import net.uiam.protocol.enums.ProtocolTypeEnum
import net.uiam.protocol.enums.StorageTypeEnum

/**
 * 协议配置接口
 *
 * 定义协议配置的通用接口，所有协议配置都需要实现此接口
 *
 * @author UIAM Team
 */
interface IProtocolConfig {

    /**
     * 获取协议类型
     */
    fun getProtocolTypeEnum(): ProtocolTypeEnum

    /**
     * 是否启用该协议
     */
    fun isEnabled(): Boolean

    /**
     * 获取协议配置名称
     */
    fun getName(): String

    /**
     * 获取协议端点基础路径
     */
    fun getBasePath(): String

    /**
     * 获取访问令牌过期时间（秒）
     */
    fun getAccessTokenExpire(): Long

    /**
     * 获取刷新令牌过期时间（秒）
     */
    fun getRefreshTokenExpire(): Long

    /**
     * 获取存储类型
     */
    fun getStorageType(): StorageTypeEnum

    /**
     * 获取最大认证失败次数
     */
    fun getMaxFailedAttempts(): Int

    /**
     * 获取锁定时间（秒）
     */
    fun getLockDuration(): Long

    /**
     * 获取加密算法
     */
    fun getEncryptionAlgorithm(): String

    /**
     * 获取是否启用 HTTPS
     */
    fun isHttpsEnabled(): Boolean

    /**
     * 获取额外配置
     */
    fun getAdditionalConfig(): Map<String, Any>
}

/**
 * 协议配置基础实现
 */
abstract class AbstractProtocolConfig(
    private val protocolType: ProtocolTypeEnum,
    private val enabled: Boolean = true,
    private val name: String,
    private val basePath: String,
    private val accessTokenExpire: Long = 3600,
    private val refreshTokenExpire: Long = 86400,
    private val storageType: StorageTypeEnum = StorageTypeEnum.IN_MEMORY,
    private val maxFailedAttempts: Int = 5,
    private val lockDuration: Long = 1800,
    private val encryptionAlgorithm: String = "HS256",
    private val httpsEnabled: Boolean = false,
    private val additionalConfig: Map<String, Any> = emptyMap()
) : IProtocolConfig {

    override fun getProtocolTypeEnum(): ProtocolTypeEnum = protocolType

    override fun isEnabled(): Boolean = enabled

    override fun getName(): String = name

    override fun getBasePath(): String = basePath

    override fun getAccessTokenExpire(): Long = accessTokenExpire

    override fun getRefreshTokenExpire(): Long = refreshTokenExpire

    override fun getStorageType(): StorageTypeEnum = storageType

    override fun getMaxFailedAttempts(): Int = maxFailedAttempts

    override fun getLockDuration(): Long = lockDuration

    override fun getEncryptionAlgorithm(): String = encryptionAlgorithm

    override fun isHttpsEnabled(): Boolean = httpsEnabled

    override fun getAdditionalConfig(): Map<String, Any> = additionalConfig
}
