package net.uiam.protocol.storage

import net.uiam.protocol.enums.StorageTypeEnum

/**
 * 协议存储工厂
 *
 * 根据存储类型创建对应的存储实现
 *
 * @author UIAM Team
 */
interface IProtocolStorageFactory {

    /**
     * 创建存储实例
     */
    fun createStorage(storageType: StorageTypeEnum): IProtocolStorage

    /**
     * 获取默认存储实例
     */
    fun getDefaultStorage(): IProtocolStorage
}
