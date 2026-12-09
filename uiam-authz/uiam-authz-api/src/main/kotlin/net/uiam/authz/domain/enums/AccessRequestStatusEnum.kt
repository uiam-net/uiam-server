package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 访问申请状态（access-request S7）。
 *
 * 单级审批 MVP 状态机：PENDING → APPROVED/REJECTED（审批人裁定）或
 * CANCELLED（申请人撤回）；后三者为终态，治理留痕不软删。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
enum class AccessRequestStatusEnum(val code: String) {

    PENDING("PENDING"),
    APPROVED("APPROVED"),
    REJECTED("REJECTED"),
    CANCELLED("CANCELLED");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): AccessRequestStatusEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        fun fromCode(code: String?): AccessRequestStatusEnum? =
            code?.let { c -> entries.firstOrNull { it.code == c } }
    }
}
