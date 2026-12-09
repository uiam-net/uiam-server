package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 租户配置实体
 *
 * 用于存储租户级别的配置信息，支持动态配置。
 * 配置数据以 JSON 格式存储，支持多种数据类型。
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
data class TenantConfigEntity(

    /**
     * 主键 ID
     */
    var id: Long? = null,

    /**
     * 全局唯一标识
     */
    var uuid: String? = null,

    /**
     * 租户 ID
     */
    var tenantId: Long? = null,

    /**
     * 配置键
     *
     * 唯一标识配置项，格式：group.key
     * 例如：
     * - system.name (系统名称)
     * - security.session.timeout (会话超时)
     * - quota.max_users (最大用户数)
     */
    var configKey: String? = null,

    /**
     * 配置值
     *
     * 根据 dataType 存储不同类型的数据
     * - STRING: 字符串值
     * - JSON: JSON 对象（转义字符串）
     * - NUMBER: 数字值（转为字符串）
     * - BOOLEAN: 布尔值（"true" 或 "false"）
     */
    var configValue: String? = null,

    /**
     * 数据类型
     *
     * 枚举值：
     * - STRING: 字符串类型
     * - JSON: JSON 对象类型
     * - NUMBER: 数字类型
     * - BOOLEAN: 布尔类型
     */
    var dataType: String? = null,

    /**
     * 是否加密存储
     *
     * true - 配置值加密存储（敏感信息）
     * false - 配置值明文存储
     */
    var isEncrypted: Boolean? = null,

    /**
     * 配置描述
     */
    var description: String? = null,

    /**
     * 默认值
     *
     * 当配置不存在时使用的默认值
     */
    var defaultValue: String? = null,

    /**
     * 配置分组
     *
     * 用于配置的逻辑分组，便于管理
     * 例如：system, security, quota, feature
     */
    var configGroup: String? = null,

    /**
     * 是否公开
     *
     * true - 可以通过 API 查询
     * false - 仅内部使用
     */
    var isPublic: Boolean? = null,

    /**
     * 是否只读
     *
     * true - 系统配置，不可修改
     * false - 用户可修改
     */
    var isReadonly: Boolean? = null,

    /**
     * 创建时间
     */
    var createdAt: OffsetDateTime? = null,

    /**
     * 更新时间
     */
    var updatedAt: OffsetDateTime? = null,

    /**
     * 创建人
     */
    var createdBy: Long? = null,

    /**
     * 更新人
     */
    var updatedBy: Long? = null,

    /**
     * 删除时间
     */
    var deletedAt: OffsetDateTime? = null

) {

    companion object {

        /**
         * 数据类型枚举
         */
        const val TYPE_STRING = "STRING"
        const val TYPE_JSON = "JSON"
        const val TYPE_NUMBER = "NUMBER"
        const val TYPE_BOOLEAN = "BOOLEAN"

        /**
         * 配置分组常量
         */
        const val GROUP_SYSTEM = "system"           // 系统配置
        const val GROUP_SECURITY = "security"       // 安全配置
        const val GROUP_QUOTA = "quota"            // 配额配置
        const val GROUP_FEATURE = "feature"        // 功能开关
        const val GROUP_UI = "ui"                  // UI 配置
        const val GROUP_EMAIL = "email"            // 邮件配置
        const val GROUP_SMS = "sms"                // 短信配置
        const val GROUP_OAUTH = "oauth"            // OAuth 配置
    }

    /**
     * 数据类型枚举
     */
    enum class DataType(val value: String) {
        STRING("STRING"),
        JSON("JSON"),
        NUMBER("NUMBER"),
        BOOLEAN("BOOLEAN");

        companion object {
            fun from(value: String?): DataType {
                return values().find { it.value == value } ?: STRING
            }
        }
    }

    /**
     * 获取字符串值
     */
    fun asString(): String? {
        return configValue
    }

    /**
     * 获取数字值
     */
    fun asNumber(): Number? {
        return configValue?.toDoubleOrNull()
    }

    /**
     * 获取布尔值
     */
    fun asBoolean(): Boolean? {
        return configValue?.toBoolean()
    }

    /**
     * 获取 JSON 值
     */
    fun asJson(): String? {
        return if (dataType == DataType.JSON.value) {
            configValue
        } else {
            null
        }
    }

    /**
     * 检查是否是敏感配置
     */
    fun isSensitive(): Boolean {
        return isEncrypted == true
    }

    /**
     * 检查是否可修改
     */
    fun isEditable(): Boolean {
        return isReadonly != true
    }
}
