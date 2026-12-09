package net.uiam.audit.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 身份域自然语言查询意图枚举（identity-nl-query P17）。
 *
 * LLM 只负责把问题映射到其中一个意图并填参数；查询本体由确定性 SQL 执行。
 * 无法映射时意图为 null，服务层返回 UNMAPPED 而不是报错。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
enum class IdentityQueryIntentEnum(val code: String, val description: String) {

    ROLE_HOLDERS("ROLE_HOLDERS", "持有匹配角色的成员"),
    PERMISSION_HOLDERS("PERMISSION_HOLDERS", "持有匹配权限的成员"),
    DORMANT_MEMBERS("DORMANT_MEMBERS", "超过 N 天未成功登录的成员"),
    RISK_LABEL_MEMBERS("RISK_LABEL_MEMBERS", "带活跃风险标签的成员");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): IdentityQueryIntentEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        fun fromCode(code: String?): IdentityQueryIntentEnum? =
            code?.let { c -> entries.find { it.code.equals(c, true) } }
    }
}
