package net.uiam.core.service.system

import net.uiam.core.domain.resp.TenantConfigResp

/**
 * 租户配置服务接口
 *
 * 提供租户级别的配置管理功能：
 * - 配置的 CRUD 操作
 * - 配置缓存管理
 * - 配置变更审计
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
interface ITenantConfigService {

    /**
     * 获取配置值（字符串）
     *
     * @param tenantId 租户 ID
     * @param key 配置键
     * @return 配置值，如果不存在则返回默认值
     */
    fun getString(tenantId: Long, key: String): String?

    /**
     * 获取配置值（字符串），带默认值
     *
     * @param tenantId 租户 ID
     * @param key 配置键
     * @param defaultValue 默认值
     * @return 配置值
     */
    fun getString(tenantId: Long, key: String, defaultValue: String): String

    /**
     * 获取配置值（数字）
     *
     * @param tenantId 租户 ID
     * @param key 配置键
     * @return 配置值，如果不存在或转换失败则返回 null
     */
    fun getNumber(tenantId: Long, key: String): Number?

    /**
     * 获取配置值（布尔）
     *
     * @param tenantId 租户 ID
     * @param key 配置键
     * @return 配置值，如果不存在则返回 false
     */
    fun getBoolean(tenantId: Long, key: String): Boolean

    /**
     * 获取配置值（JSON）
     *
     * @param tenantId 租户 ID
     * @param key 配置键
     * @return JSON 字符串，如果不存在或类型不匹配则返回 null
     */
    fun getJson(tenantId: Long, key: String): String?

    /**
     * 设置配置值
     *
     * @param tenantId 租户 ID
     * @param key 配置键
     * @param value 配置值
     * @param dataType 数据类型（默认 STRING）
     * @param operatorId 操作人 ID
     * @return 更新后的配置
     */
    fun set(
        tenantId: Long,
        key: String,
        value: Any,
        dataType: String = "string",
        operatorId: String? = null
    ): TenantConfigResp

    /**
     * 设置配置值（带描述）
     *
     * @param tenantId 租户 ID
     * @param key 配置键
     * @param value 配置值
     * @param description 描述
     * @param dataType 数据类型
     * @param operatorId 操作人 ID
     * @return 更新后的配置
     */
    fun set(
        tenantId: Long,
        key: String,
        value: Any,
        description: String? = null,
        dataType: String = "string",
        operatorId: String? = null
    ): TenantConfigResp

    /**
     * 删除配置
     *
     * @param tenantId 租户 ID
     * @param key 配置键
     * @param operatorId 操作人 ID
     */
    fun delete(tenantId: Long, key: String, operatorId: String? = null)

    /**
     * 获取租户的所有配置
     *
     * @param tenantId 租户 ID
     * @return 配置 Map
     */
    fun getAll(tenantId: Long): Map<String, Any>

    /**
     * 按分组获取配置
     *
     * @param tenantId 租户 ID
     * @param group 配置分组
     * @return 配置 Map
     */
    fun getByGroup(tenantId: Long, group: String): Map<String, Any>

    /**
     * 刷新配置缓存
     *
     * @param tenantId 租户 ID
     * @param key 配置键（可选，为空则刷新所有）
     */
    fun refreshCache(tenantId: Long, key: String? = null)

    /**
     * 批量设置配置
     *
     * @param tenantId 租户 ID
     * @param configs 配置 Map
     * @param operatorId 操作人 ID
     */
    fun setBatch(
        tenantId: Long,
        configs: Map<String, Any>,
        operatorId: String? = null
    )

    /**
     * 检查配置是否存在
     *
     * @param tenantId 租户 ID
     * @param key 配置键
     * @return true 如果配置存在
     */
    fun exists(tenantId: Long, key: String): Boolean

    /**
     * 获取配置实体
     *
     * @param tenantId 租户 ID
     * @param key 配置键
     * @return 配置实体，如果不存在则返回 null
     */
    fun getEntity(tenantId: Long, key: String): TenantConfigResp?

    /**
     * 获取公共配置列表
     *
     * @param tenantId 租户 ID
     * @return 公共配置列表
     */
    fun getPublicConfigs(tenantId: Long): List<TenantConfigResp>
}
