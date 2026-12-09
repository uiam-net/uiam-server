package net.uiam.connector.core.registry

import net.uiam.connector.core.api.ConnectorProvider
import net.uiam.connector.core.api.ConnectorType
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.stereotype.Component

/**
 * Connector 提供者注册中心
 *
 * 自动发现并注册所有 ConnectorProvider 实现。
 * Spring 容器启动时自动注入所有 ConnectorProvider Bean。
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
@Component
open class ConnectorRegistry {

    private val logger = LoggerFactory.getLogger(ConnectorRegistry::class.java)

    private lateinit var internalProviderMap: Map<String, ConnectorProvider>

    @Autowired
    fun setProviders(providers: List<ConnectorProvider>) {
        internalProviderMap = providers.associateBy { it.type.code }
        logger.info("Registered {} connector providers: {}", internalProviderMap.size, internalProviderMap.keys)
    }

    /**
     * 根据类型获取 Connector 提供者
     */
    open fun getProvider(type: ConnectorType): ConnectorProvider? = internalProviderMap[type.code]

    /**
     * 根据类型代码获取 Connector 提供者
     */
    open fun getProvider(code: String): ConnectorProvider? = internalProviderMap[code]

    /**
     * 获取所有已注册的 Connector 类型
     */
    open fun getAllTypes(): List<ConnectorType> = internalProviderMap.values.map { it.type }
}
