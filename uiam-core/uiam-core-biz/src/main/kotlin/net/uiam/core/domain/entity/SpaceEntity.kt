package net.uiam.core.domain.entity

import net.uiam.core.domain.enums.SpaceModeEnum
import net.uiam.core.domain.enums.SpaceTierEnum
import java.time.LocalDateTime

data class SpaceEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 租户ID */
    var tenantId: Long? = null,

    /** 空间代码（租户内唯一） */
    var code: String? = null,

    /** 空间名称 */
    var name: String? = null,

    /** 空间类型：project-项目, department-部门, team-团队 */
    var type: String? = null,

    /** 保护级别：SYSTEM=系统内置（不可删除），CUSTOM=用户创建 */
    var protection: String = "CUSTOM",

    /** 空间分级：system/tenant/workspace/resource */
    var tier: String = "tenant",

    /** 空间描述 */
    var description: String? = null,

    /** 状态：0-禁用，1-启用 */
    var status: Int? = null,

    // ========== EIAM/CIAM 模式配置 ==========

    /** 空间模式：eiam-企业员工认证，ciam-消费者用户认证 */
    var mode: String? = "eiam",

    /** 是否启用组织架构（仅EIAM有效） */
    var enableOrganization: Boolean = false,

    /** 是否启用权限管理 */
    var enablePermission: Boolean = true,

    /** 是否启用用户自助注册（仅CIAM有效） */
    var enableSelfRegistration: Boolean = false,

    /** 是否启用社交登录（仅CIAM有效） */
    var enableSocialLogin: Boolean = false,

    /** 模式最后切换时间 */
    var modeSwitchedAt: LocalDateTime? = null,

    /** 模式切换操作人ID */
    var modeSwitchedBy: String? = null,

    // ========== Passkey 配置 ==========

    /** 是否启用 Passkey 登录 */
    var passkeyEnabled: Boolean = false,

    /** Passkey RP ID（Relying Party ID） */
    var passkeyRpId: String? = null,

    /** Passkey RP 显示名称 */
    var passkeyRpName: String? = null,

    /** Passkey 源（Origin） */
    var passkeyRpOrigin: String? = null,

    /** Passkey 认证超时时间（秒） */
    var passkeyTimeout: Int? = null,

    /** Passkey 用户验证要求：required, preferred, discouraged */
    var passkeyUserVerification: String? = null,

    /** Passkey 证明类型：none, indirect, direct, enterprise */
    var passkeyAttestation: String? = null,

    // ========== 密码策略配置 ==========

    /** 密码最小长度 */
    var passwordMinLength: Int = 8,

    /** 密码最大长度 */
    var passwordMaxLength: Int = 128,

    /** 是否要求大写字母 */
    var passwordRequireUppercase: Boolean = true,

    /** 是否要求小写字母 */
    var passwordRequireLowercase: Boolean = true,

    /** 是否要求数字 */
    var passwordRequireDigit: Boolean = true,

    /** 是否要求特殊字符 */
    var passwordRequireSpecial: Boolean = false,

    /** BCrypt 加密强度（4-31） */
    var passwordBcryptStrength: Int = 10,

    /** 密码历史记录数（防止重复使用旧密码） */
    var passwordHistoryCount: Int = 5,

    /** 密码过期天数（0 表示永不过期） */
    var passwordExpireDays: Int = 0,

    /** 密码过期前提醒天数 */
    var passwordExpireReminderDays: Int = 7,

    /** 是否禁止密码包含用户名 */
    var passwordForbidUsername: Boolean = true,

    /** 是否禁止常见弱密码 */
    var passwordForbidCommon: Boolean = true,

    /** 所有者用户ID */
    var ownerId: Long? = null,

    /** 是否已暂停 */
    var isSuspended: Boolean = false,

    /** 创建时间 */
    var createdAt: LocalDateTime? = null,

    /** 更新时间 */
    var updatedAt: LocalDateTime? = null,

    /** 删除时间 */
    var deletedAt: LocalDateTime? = null
) {
    // ========== EIAM/CIAM 模式相关方法 ==========

    /** 获取空间模式枚举 */
    fun getModeEnum(): SpaceModeEnum? {
        return SpaceModeEnum.fromCode(mode)
    }

    /** 判断是否为EIAM模式 */
    fun isEIAM(): Boolean {
        return getModeEnum() == SpaceModeEnum.EIAM
    }

    /** 判断是否为CIAM模式 */
    fun isCIAM(): Boolean {
        return getModeEnum() == SpaceModeEnum.CIAM
    }

    /** 判断是否启用组织架构 */
    fun isOrganizationEnabled(): Boolean = enableOrganization

    /** 判断是否启用权限管理 */
    fun isPermissionEnabled(): Boolean = enablePermission

    /** 判断是否启用自助注册 */
    fun isSelfRegistrationEnabled(): Boolean = enableSelfRegistration

    /** 判断是否启用社交登录 */
    fun isSocialLoginEnabled(): Boolean = enableSocialLogin

    // ========== 状态相关方法 ==========

    /** 是否为系统内置空间（不可删除） */
    fun isSystemProtected(): Boolean = "SYSTEM" == protection

    // ========== Tier 分级相关方法 ==========

    /** 获取空间分级枚举 */
    fun getTierEnum(): SpaceTierEnum? {
        return SpaceTierEnum.fromCode(tier)
    }

    /** 是否可以访问 Console */
    fun canAccessConsole(): Boolean {
        return getTierEnum()?.canAccessConsole ?: false
    }

    /** 是否可以切换空间 */
    fun canSwitchSpace(): Boolean {
        return getTierEnum()?.canSwitchSpace ?: false
    }

    /** tier 是否固定不可修改 */
    fun isTierFixed(): Boolean {
        return getTierEnum()?.isFixed ?: true
    }

    /** 是否为租户默认空间（tier=system 或 tier=tenant） */
    fun isDefaultSpace(): Boolean {
        return tier == "system" || tier == "tenant"
    }

    /** 判断空间是否启用 */
    fun isEnabled(): Boolean = status == 1

    /** 判断空间是否禁用 */
    fun isDisabled(): Boolean = status == 0

    /** 判断是否已删除 */
    fun isDeleted(): Boolean = deletedAt != null
}
