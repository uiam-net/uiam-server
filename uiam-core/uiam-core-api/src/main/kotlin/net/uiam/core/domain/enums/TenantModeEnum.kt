package net.uiam.core.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 租户模式枚举
 *
 * 定义UIAM支持的两种租户模式：
 * - EIAM (Enterprise IAM): 企业员工认证 - 面向企业内部员工
 * - CIAM (Consumer IAM): 消费者用户认证 - 面向C端用户
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
enum class TenantModeEnum(val code: String, val description: String) {


    /**
     * EIAM (Enterprise IAM) - 企业员工认证
     *
     * 适用场景：企业内部员工身份管理
     * 核心特性：
     * - 组织架构管理（树形结构）
     * - 部门/团队管理
     * - 员工与组织关联
     * - 权限基于角色和数据范围
     */
    EIAM("EIAM", "企业员工认证 - 包含组织架构、复杂权限"),

    /**
     * CIAM (Consumer IAM) - 消费者用户认证
     *
     * 适用场景：企业面向用户的身份管理（如SaaS应用的终端用户）
     * 核心特性：
     * - 用户自助注册
     * - 密码重置
     * - 社交登录集成
     * - 用户偏好设置
     */
    CIAM("CIAM", "消费者用户认证 - 简化权限、自助注册");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): TenantModeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析租户模式
         *
         * @param code 模式代码（EIAM/CIAM）
         * @return 租户模式枚举，如果代码无效则返回null
         */
        fun fromCode(code: String?): TenantModeEnum? {
            if (code.isNullOrBlank()) return CIAM // 默认CIAM模式
            return entries.find { it.code == code }
        }

        /**
         * 验证代码是否有效
         *
         * @param code 模式代码
         * @return true 如果代码有效
         */
        fun isValidCode(code: String?): Boolean {
            return fromCode(code) != null
        }
    }

    /**
     * 是否为EIAM模式
     */
    fun isEIAM(): Boolean = this == EIAM

    /**
     * 是否为CIAM模式
     */
    fun isCIAM(): Boolean = this == CIAM

    /**
     * 是否支持组织架构
     *
     * @return true 如果是EIAM模式
     */
    fun supportsOrganization(): Boolean = this == EIAM

    /**
     * 是否支持自助注册
     *
     * @return true 如果是CIAM模式
     */
    fun supportsSelfRegistration(): Boolean = this == CIAM

    /**
     * 是否支持社交登录
     *
     * @return true 如果是CIAM模式
     */
    fun supportsSocialLogin(): Boolean = this == CIAM
}
