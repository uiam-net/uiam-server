package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 策略效果枚举（ABAC 策略 / ACL 条目共用）
 *
 * 存储值与 `authz_abac_policies.effect`、`authz_acl_entries.effect` 列对齐（大写）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
enum class PolicyEffectEnum {

    /** 允许 */
    PERMIT,

    /** 拒绝（deny-override：任一 DENY 命中即整体拒绝） */
    DENY,

    /** 需要动作级人工审批（HITL，ADR-3 / ADR-4） */
    REQUIRE_APPROVAL,
    ;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): PolicyEffectEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从存储值解析（忽略大小写）；非法值返回 null
         */
        fun fromString(value: String?): PolicyEffectEnum? {
            return entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
