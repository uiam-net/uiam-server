package net.uiam.protocol.enums

/**
 * 存储类型枚举
 *
 * 定义协议支持的存储类型：
 * - IN_MEMORY: 内存存储，适用于开发测试
 * - REDIS: Redis 存储，适用于生产环境
 * - DATABASE: 数据库存储，适用于持久化需求
 *
 * @author UIAM Team
 */
enum class StorageTypeEnum {
    /**
     * 内存存储
     */
    IN_MEMORY,

    /**
     * Redis 存储
     */
    REDIS,

    /**
     * 数据库存储
     */
    DATABASE
}
