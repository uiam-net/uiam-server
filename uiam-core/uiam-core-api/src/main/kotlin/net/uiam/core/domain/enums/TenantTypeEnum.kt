package net.uiam.core.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 租户类型枚举
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class TenantTypeEnum(val code: String, val description: String) {

    /**
     * 系统租户
     *
     * - 系统内置的租户，拥有最高权限
     * - 可以创建和管理系统角色（BUILTIN）
     * - 通常只有一个系统租户（ID=1）
     */
    SYSTEM("SYSTEM", "系统租户"),

    /**
     * 企业租户
     *
     * - 普通的企业或组织租户
     * - 只能创建和管理自定义角色（CUSTOM）
     * - 不能创建系统角色
     */
    ENTERPRISE("ENTERPRISE", "企业租户"),

    /**
     * 试用租户
     *
     * - 试用期的租户，功能可能受限
     * - 只能创建自定义角色（CUSTOM）
     * - 通常有时间限制
     */
    TRIAL("TRIAL", "试用租户");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): TenantTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 根据代码获取枚举
         */
        fun fromCode(code: String?): TenantTypeEnum? {
            return values().find { it.code == code }
        }

        /**
         * 判断是否是系统租户
         */
        fun isSystemTenant(code: String?): Boolean {
            return fromCode(code) == SYSTEM
        }
    }
}
