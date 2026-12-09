package net.uiam.protocol.service

import net.uiam.protocol.config.IProtocolConfig
import net.uiam.protocol.enums.ProtocolTypeEnum
import net.uiam.protocol.provider.IProtocolProvider
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component

/**
 * 协议注册中心
 *
 * 管理所有已注册的协议提供者
 *
 * @author UIAM Team
 */
@Component
open class ProtocolRegistry {

    private val logger = LoggerFactory.getLogger(ProtocolRegistry::class.java)
    private val providers = mutableMapOf<ProtocolTypeEnum, IProtocolProvider>()
    private val protocolPriorities = mutableMapOf<ProtocolTypeEnum, Int>()

    /**
     * 注册协议提供者
     */
    fun register(provider: IProtocolProvider, priority: Int = 0) {
        val protocolType = provider.getProtocolTypeEnum()
        providers[protocolType] = provider
        protocolPriorities[protocolType] = priority
        provider.initialize()
        logger.info("Registered protocol provider: {} with priority: {}", protocolType, priority)
    }

    /**
     * 注销协议提供者
     */
    fun unregister(protocolType: ProtocolTypeEnum) {
        val provider = providers.remove(protocolType)
        protocolPriorities.remove(protocolType)
        provider?.destroy()
        logger.info("Unregistered protocol provider: {}", protocolType)
    }

    /**
     * 获取协议提供者
     */
    fun getProvider(protocolType: ProtocolTypeEnum): IProtocolProvider? {
        return providers[protocolType]
    }

    /**
     * 获取协议配置
     */
    fun getProtocolConfig(protocolType: ProtocolTypeEnum): IProtocolConfig? {
        return getProvider(protocolType)?.getConfig()
    }

    /**
     * 获取所有已注册的协议提供者
     */
    fun getAllProviders(): Collection<IProtocolProvider> {
        return providers.values
    }

    /**
     * 获取所有已注册的协议类型
     */
    fun getAllProtocolTypeEnums(): Set<ProtocolTypeEnum> {
        return providers.keys
    }

    /**
     * 获取所有已启用的协议类型
     */
    fun getEnabledProtocols(): List<ProtocolTypeEnum> {
        return providers.values
            .filter { it.getConfig().isEnabled() }
            .sortedBy { protocolPriorities[it.getProtocolTypeEnum()] ?: 0 }
            .map { it.getProtocolTypeEnum() }
    }

    /**
     * 获取按优先级排序的协议提供者
     */
    fun getProvidersByPriority(): List<IProtocolProvider> {
        return providers.values
            .sortedBy { protocolPriorities[it.getProtocolTypeEnum()] ?: 0 }
    }

    /**
     * 检查协议是否已注册
     */
    fun isRegistered(protocolType: ProtocolTypeEnum): Boolean {
        return providers.containsKey(protocolType)
    }

    /**
     * 检查协议是否已启用
     */
    fun isProtocolEnabled(protocolType: ProtocolTypeEnum): Boolean {
        return getProvider(protocolType)?.getConfig()?.isEnabled() ?: false
    }

    /**
     * 更新协议优先级
     */
    fun updateProtocolPriority(protocolType: ProtocolTypeEnum, priority: Int) {
        if (isRegistered(protocolType)) {
            protocolPriorities[protocolType] = priority
            logger.info("Updated priority for protocol {} to {}", protocolType, priority)
        }
    }

    /**
     * 获取协议优先级
     */
    fun getProtocolPriority(protocolType: ProtocolTypeEnum): Int {
        return protocolPriorities[protocolType] ?: 0
    }

    /**
     * 销毁所有协议提供者
     */
    fun destroyAll() {
        providers.values.forEach {
            try {
                it.destroy()
            } catch (e: Exception) {
                logger.error("Error destroying protocol provider: {}", it.getProtocolTypeEnum(), e)
            }
        }
        providers.clear()
        protocolPriorities.clear()
        logger.info("Destroyed all protocol providers")
    }

    /**
     * 获取协议状态信息
     */
    fun getProtocolStatus(): Map<ProtocolTypeEnum, Map<String, Any>> {
        return providers.mapValues { (_, provider) ->
            mapOf(
                "enabled" to provider.getConfig().isEnabled(),
                "name" to provider.getConfig().getName(),
                "basePath" to provider.getConfig().getBasePath(),
                "priority" to (protocolPriorities[provider.getProtocolTypeEnum()] ?: 0)
            )
        }
    }
}
