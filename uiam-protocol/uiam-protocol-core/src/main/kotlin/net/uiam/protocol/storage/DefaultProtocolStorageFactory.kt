package net.uiam.protocol.storage

import net.uiam.protocol.enums.StorageTypeEnum
import net.uiam.protocol.storage.impl.InMemoryProtocolStorage
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component

/**
 * 默认协议存储工厂
 *
 * 根据存储类型创建对应的存储实现
 *
 * @author UIAM Team
 */
@Component
class DefaultProtocolStorageFactory : IProtocolStorageFactory {

    private val logger = LoggerFactory.getLogger(DefaultProtocolStorageFactory::class.java)
    private val storageInstances = mutableMapOf<StorageTypeEnum, IProtocolStorage>()

    override fun createStorage(storageType: StorageTypeEnum): IProtocolStorage {
        return storageInstances.computeIfAbsent(storageType) { type ->
            when (type) {
                StorageTypeEnum.IN_MEMORY -> {
                    val storage = InMemoryProtocolStorage()
                    storage.initialize()
                    logger.info("Created in-memory protocol storage")
                    storage
                }

                StorageTypeEnum.REDIS -> {
                    // TODO: 实现 Redis 存储
                    logger.warn("Redis storage not implemented, using in-memory storage as fallback")
                    val storage = InMemoryProtocolStorage()
                    storage.initialize()
                    storage
                }

                StorageTypeEnum.DATABASE -> {
                    // TODO: 实现数据库存储
                    logger.warn("Database storage not implemented, using in-memory storage as fallback")
                    val storage = InMemoryProtocolStorage()
                    storage.initialize()
                    storage
                }
            }
        }
    }

    override fun getDefaultStorage(): IProtocolStorage {
        return createStorage(StorageTypeEnum.IN_MEMORY)
    }

    /**
     * 销毁所有存储实例
     */
    fun destroyAll() {
        storageInstances.values.forEach { it.destroy() }
        storageInstances.clear()
        logger.info("Destroyed all protocol storage instances")
    }

    /**
     * 获取存储实例数量
     */
    fun getStorageInstanceCount(): Int {
        return storageInstances.size
    }
}
