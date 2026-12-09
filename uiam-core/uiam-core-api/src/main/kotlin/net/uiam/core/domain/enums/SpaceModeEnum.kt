package net.uiam.core.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 空间模式枚举
 *
 * @description
 * 定义空间的认证模式，区分内部员工和外部用户
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class SpaceModeEnum(val code: String, val displayName: String, val description: String) {

    /**
     * 企业 IAM 模式
     *
     * - 面向企业内部员工的身份认证
     * - 支持组织架构（部门、团队）
     * - 复杂的权限管理
     * - 员工账号由管理员创建
     */
    EIAM("eiam", "EIAM", "企业IAM - 面向内部员工的身份认证"),

    /**
     * 消费者 IAM 模式
     *
     * - 面向外部用户的身份认证
     * - 支持用户自助注册
     * - 社交登录集成
     * - 灵活的用户画像
     * - 开放 API 访问
     */
    CIAM("ciam", "CIAM", "消费者IAM - 面向外部用户的身份认证");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): SpaceModeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析枚举
         */
        fun fromCode(code: String?): SpaceModeEnum? {
            return code?.let { c ->
                entries.find { it.code.equals(c, ignoreCase = true) }
            }
        }

        /**
         * 验证模式是否有效
         */
        fun isValid(code: String?): Boolean {
            return fromCode(code) != null
        }
    }

    /**
     * 是否是 EIAM 模式
     */
    fun isEIAM(): Boolean = this == EIAM

    /**
     * 是否是 CIAM 模式
     */
    fun isCIAM(): Boolean = this == CIAM
}
