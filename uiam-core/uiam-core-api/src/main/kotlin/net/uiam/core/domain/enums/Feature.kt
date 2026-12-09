package net.uiam.core.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 空间功能特性枚举
 *
 * 定义可以通过 EIAM/CIAM 模式门控的功能特性。
 * 每个特性对应 SpaceEntity 中的一个布尔字段或从模式派生的默认值。
 *
 * @author UIAM Team
 * @since 2026-04-22
 */
enum class Feature(
    val description: String,
    val eiamDefault: Boolean = false,
    val ciamDefault: Boolean = false
) {

    /**
     * 组织架构管理
     */
    ORGANIZATION("组织架构管理", eiamDefault = true, ciamDefault = false),

    /**
     * 自注册
     */
    SELF_REGISTRATION("自注册", eiamDefault = false, ciamDefault = true),

    /**
     * 社交登录
     */
    SOCIAL_LOGIN("社交登录", eiamDefault = false, ciamDefault = true),

    /**
     * 岗位账号
     */
    POSITION_ACCOUNT("岗位账号", eiamDefault = true, ciamDefault = false),

    /**
     * 外包人员
     */
    EXTERNAL_MEMBER("外包人员", eiamDefault = true, ciamDefault = false),

    /**
     * 用户组管理
     */
    USER_GROUP("用户组管理", eiamDefault = true, ciamDefault = true);

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): Feature? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        fun fromString(value: String?): Feature? {
            return entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
