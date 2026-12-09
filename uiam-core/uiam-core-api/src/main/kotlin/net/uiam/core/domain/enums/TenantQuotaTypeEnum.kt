package net.uiam.core.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 配额类型枚举
 *
 * 定义租户配额的类型：
 * - USER: 用户配额
 * - SPACE: 空间配额
 * - AGENT: 数字员工配额
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
enum class TenantQuotaTypeEnum {

    /** 用户配额 */
    USER,

    /** 空间配额 */
    SPACE,

    /** 数字员工配额 */
    AGENT;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): TenantQuotaTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }
    }
}
