package net.uiam.audit.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 审计类型枚举
 *
 * @author UIAM Team
 */
enum class AuditTypeEnum(val code: String, val description: String) {

    /**
     * 认证审计 - 登录、登出、密码修改等
     */
    AUTHENTICATION("AUTHENTICATION", "认证审计"),

    /**
     * 授权审计 - 权限分配、角色变更等
     */
    AUTHORIZATION("AUTHORIZATION", "授权审计"),

    /**
     * 数据审计 - 数据增删改查操作
     */
    DATA("DATA", "数据审计"),

    /**
     * 系统审计 - 系统配置、参数修改等
     */
    SYSTEM("SYSTEM", "系统审计"),

    /**
     * 安全审计 - 安全相关事件
     */
    SECURITY("SECURITY", "安全审计"),

    /**
     * 访问审计 - API 访问记录
     */
    ACCESS("ACCESS", "访问审计");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): AuditTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        fun fromCode(code: String): AuditTypeEnum? {
            return entries.find { it.code == code }
        }
    }
}
