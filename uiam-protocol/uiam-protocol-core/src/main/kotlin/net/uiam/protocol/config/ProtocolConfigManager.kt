package net.uiam.protocol.config

import net.uiam.protocol.enums.ProtocolTypeEnum
import net.uiam.protocol.enums.StorageTypeEnum
import net.uiam.protocol.storage.IProtocolStorage
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component

/**
 * 协议配置管理器
 *
 * 负责协议配置的加载、验证和管理
 *
 * @author UIAM Team
 */
@Component
class ProtocolConfigManager(
    private val protocolStorage: IProtocolStorage
) {

    private val logger = LoggerFactory.getLogger(ProtocolConfigManager::class.java)
    private val configValidators = mutableMapOf<ProtocolTypeEnum, ProtocolConfigValidator>()

    /**
     * 加载协议配置
     */
    fun loadProtocolConfig(protocolType: ProtocolTypeEnum): IProtocolConfig? {
        val config = protocolStorage.getProtocolConfig(protocolType)
        if (config != null) {
            logger.info("Loaded protocol config for: {}", protocolType)
        } else {
            logger.warn("No protocol config found for: {}", protocolType)
        }
        return config
    }

    /**
     * 保存协议配置
     */
    fun saveProtocolConfig(config: IProtocolConfig): Boolean {
        if (validateConfig(config)) {
            val result = protocolStorage.storeProtocolConfig(config)
            if (result) {
                logger.info("Saved protocol config for: {}", config.getProtocolTypeEnum())
            } else {
                logger.error("Failed to save protocol config for: {}", config.getProtocolTypeEnum())
            }
            return result
        }
        return false
    }

    /**
     * 更新协议配置
     */
    fun updateProtocolConfig(config: IProtocolConfig): Boolean {
        if (validateConfig(config)) {
            val result = protocolStorage.updateProtocolConfig(config)
            if (result) {
                logger.info("Updated protocol config for: {}", config.getProtocolTypeEnum())
            } else {
                logger.error("Failed to update protocol config for: {}", config.getProtocolTypeEnum())
            }
            return result
        }
        return false
    }

    /**
     * 删除协议配置
     */
    fun deleteProtocolConfig(protocolType: ProtocolTypeEnum): Boolean {
        val result = protocolStorage.deleteProtocolConfig(protocolType)
        if (result) {
            logger.info("Deleted protocol config for: {}", protocolType)
        } else {
            logger.error("Failed to delete protocol config for: {}", protocolType)
        }
        return result
    }

    /**
     * 验证协议配置
     */
    fun validateConfig(config: IProtocolConfig): Boolean {
        val validator = configValidators[config.getProtocolTypeEnum()]
        return if (validator != null) {
            validator.validate(config)
        } else {
            // 默认验证逻辑
            validateDefaultConfig(config)
        }
    }

    /**
     * 默认配置验证逻辑
     */
    private fun validateDefaultConfig(config: IProtocolConfig): Boolean {
        // 验证协议类型
        if (config.getProtocolTypeEnum() == null) {
            logger.error("Protocol type cannot be null")
            return false
        }

        // 验证名称
        if (config.getName().isNullOrBlank()) {
            logger.error("Protocol name cannot be blank")
            return false
        }

        // 验证基础路径
        if (config.getBasePath().isNullOrBlank()) {
            logger.error("Protocol base path cannot be blank")
            return false
        }

        // 验证令牌过期时间
        if (config.getAccessTokenExpire() <= 0) {
            logger.error("Access token expire time must be greater than 0")
            return false
        }

        if (config.getRefreshTokenExpire() <= 0) {
            logger.error("Refresh token expire time must be greater than 0")
            return false
        }

        // 验证存储类型
        if (config.getStorageType() == null) {
            logger.error("Storage type cannot be null")
            return false
        }

        // 验证认证失败处理
        if (config.getMaxFailedAttempts() < 0) {
            logger.error("Max failed attempts must be non-negative")
            return false
        }

        if (config.getLockDuration() < 0) {
            logger.error("Lock duration must be non-negative")
            return false
        }

        logger.debug("Protocol config validation passed for: {}", config.getProtocolTypeEnum())
        return true
    }

    /**
     * 注册配置验证器
     */
    fun registerConfigValidator(protocolType: ProtocolTypeEnum, validator: ProtocolConfigValidator) {
        configValidators[protocolType] = validator
        logger.info("Registered config validator for: {}", protocolType)
    }

    /**
     * 获取配置验证器
     */
    fun getConfigValidator(protocolType: ProtocolTypeEnum): ProtocolConfigValidator? {
        return configValidators[protocolType]
    }

    /**
     * 创建默认协议配置
     */
    fun createDefaultConfig(protocolType: ProtocolTypeEnum): IProtocolConfig {
        return object : IProtocolConfig {
            override fun getProtocolTypeEnum(): ProtocolTypeEnum {
                return protocolType
            }

            override fun isEnabled(): Boolean {
                return true
            }

            override fun getName(): String {
                return protocolType.name
            }

            override fun getBasePath(): String {
                return "/api/protocol/${protocolType.name.lowercase()}"
            }

            override fun getAccessTokenExpire(): Long {
                return 3600L // 1 hour
            }

            override fun getRefreshTokenExpire(): Long {
                return 86400L // 24 hours
            }

            override fun getStorageType(): StorageTypeEnum {
                return StorageTypeEnum.IN_MEMORY
            }

            override fun getMaxFailedAttempts(): Int {
                return 5
            }

            override fun getLockDuration(): Long {
                return 300L // 5 minutes
            }

            override fun getEncryptionAlgorithm(): String {
                return "HS256"
            }

            override fun isHttpsEnabled(): Boolean {
                return false
            }

            override fun getAdditionalConfig(): Map<String, Any> {
                return emptyMap()
            }
        }
    }

    /**
     * 初始化默认配置
     */
    fun initializeDefaultConfigs() {
        ProtocolTypeEnum.entries.forEach { protocolType ->
            if (loadProtocolConfig(protocolType) == null) {
                val defaultConfig = createDefaultConfig(protocolType)
                saveProtocolConfig(defaultConfig)
                logger.info("Initialized default config for: {}", protocolType)
            }
        }
    }
}

/**
 * 协议配置验证器
 *
 * 定义协议配置的验证逻辑
 *
 * @author UIAM Team
 */
interface ProtocolConfigValidator {

    /**
     * 验证配置
     */
    fun validate(config: IProtocolConfig): Boolean

    /**
     * 获取验证错误信息
     */
    fun getErrorMessages(): List<String>
}

/**
 * 默认协议配置验证器
 *
 * @author UIAM Team
 */
class DefaultProtocolConfigValidator : ProtocolConfigValidator {

    private val errorMessages = mutableListOf<String>()

    override fun validate(config: IProtocolConfig): Boolean {
        errorMessages.clear()

        // 验证协议类型
        if (config.getProtocolTypeEnum() == null) {
            errorMessages.add("Protocol type cannot be null")
        }

        // 验证名称
        if (config.getName().isNullOrBlank()) {
            errorMessages.add("Protocol name cannot be blank")
        }

        // 验证基础路径
        if (config.getBasePath().isNullOrBlank()) {
            errorMessages.add("Protocol base path cannot be blank")
        }

        // 验证令牌过期时间
        if (config.getAccessTokenExpire() <= 0) {
            errorMessages.add("Access token expire time must be greater than 0")
        }

        if (config.getRefreshTokenExpire() <= 0) {
            errorMessages.add("Refresh token expire time must be greater than 0")
        }

        // 验证存储类型
        if (config.getStorageType() == null) {
            errorMessages.add("Storage type cannot be null")
        }

        // 验证认证失败处理
        if (config.getMaxFailedAttempts() < 0) {
            errorMessages.add("Max failed attempts must be non-negative")
        }

        if (config.getLockDuration() < 0) {
            errorMessages.add("Lock duration must be non-negative")
        }

        return errorMessages.isEmpty()
    }

    override fun getErrorMessages(): List<String> {
        return errorMessages
    }
}
