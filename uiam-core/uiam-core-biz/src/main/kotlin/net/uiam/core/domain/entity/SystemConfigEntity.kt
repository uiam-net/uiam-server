package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 系统配置实体（运行时可热更新的 KV 配置中心）
 *
 * @author UIAM Team
 */
data class SystemConfigEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 租户ID，0表示系统级配置 */
    var tenantId: Long? = null,

    /** 空间ID，0表示租户级 */
    var spaceId: Long = 0,

    /** 配置分类（security/notify/login/branding 等） */
    var category: String = "common",

    /** 配置键（租户+空间内唯一） */
    var configKey: String? = null,

    /** 配置值（字符串/JSON） */
    var configValue: String? = null,

    /** 值类型：string/int/bool/json */
    var valueType: String = "string",

    /** 配置描述 */
    var description: String? = null,

    /** 是否系统内置（内置不可删除）：0-否，1-是 */
    var isSystem: Int = 0,

    /** 是否在控制台可见：0-隐藏，1-可见 */
    var visible: Int = 1,

    /** 状态：0-禁用，1-启用 */
    var status: Int = 1,

    /** 创建者 */
    var createdBy: String? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 更新者 */
    var updatedBy: String? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null,

    /** 删除时间 */
    var deletedAt: OffsetDateTime? = null
) {
    fun isActive(): Boolean = status == 1 && deletedAt == null

    fun isDeleted(): Boolean = deletedAt != null
}
