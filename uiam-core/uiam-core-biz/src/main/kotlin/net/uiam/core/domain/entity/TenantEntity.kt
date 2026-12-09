package net.uiam.core.domain.entity

import net.uiam.core.domain.enums.TenantTypeEnum
import java.time.OffsetDateTime

/**
 * 租户实体
 *
 * 租户是 UIAM 的最高隔离级别，代表一个企业或组织。
 * EIAM/CIAM 模式配置已移至 Space（空间）级别，以支持同一租户下不同空间的不同认证模式。
 *
 * @author UIAM Team
 */
data class TenantEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 租户代码 */
    var code: String? = null,

    /** 租户名称 */
    var name: String? = null,

    /** 状态：0-禁用，1-启用 */
    var status: Int = 1,

    /** 租户类型：SYSTEM-系统租户, ENTERPRISE-企业租户, TRIAL-试用租户 */
    var type: String? = null,  // 关键：不设置默认值，确保创建时显式指定类型

    /** 过期时间 */
    var expireTime: OffsetDateTime? = null,

    /** 用户配额（-1表示无限制） */
    var quotaUsers: Int = -1,

    /** 空间配额（-1表示无限制） */
    var quotaSpaces: Int = -1,

    /** 数字员工配额（-1表示无限制） */
    var quotaAgents: Int = -1,

    /** 删除时间 */
    var deletedAt: OffsetDateTime? = null,

    /** 删除人 */
    var deletedBy: String? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null
) {
    /** 判断租户是否启用 */
    fun isEnabled(): Boolean = status == 1 && deletedAt == null

    /** 判断租户是否禁用 */
    fun isDisabled(): Boolean = status == 0

    /** 判断是否已删除 */
    fun isDeleted(): Boolean = deletedAt != null

    /** 判断租户是否过期 */
    fun isExpired(): Boolean {
        return expireTime?.let { OffsetDateTime.now().isAfter(it) } ?: false
    }

    /** 判断是否是系统租户 */
    fun isSystemTenant(): Boolean = type == "SYSTEM"

    /** 判断是否是企业租户 */
    fun isEnterpriseTenant(): Boolean = type == "ENTERPRISE"

    /** 判断是否是试用租户 */
    fun isTrialTenant(): Boolean = type == "TRIAL"

    /**
     * 获取租户类型枚举
     */
    fun getTenantType(): TenantTypeEnum {
        return TenantTypeEnum.fromCode(type) ?: TenantTypeEnum.ENTERPRISE
    }

    /**
     * 获取租户的默认模式（从第一个空间获取）
     * 注意：EIAM/CIAM 模式现在配置在 Space 级别
     */
    fun getDefaultMode(): String? {
        // 这个方法需要在 Service 层实现，查询该租户的第一个空间的模式
        return null
    }
}
