package net.uiam.core.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 空间状态枚举
 *
 * 定义空间的所有可能状态：
 * - ACTIVE: 正常状态，可以正常使用
 * - SUSPENDED: 暂停状态，被管理员暂停
 * - DISABLED: 禁用状态，不再使用
 *
 * 状态转换规则：
 * - ACTIVE ←→ SUSPENDED (管理员操作)
 * - ACTIVE/SUSPENDED → DISABLED (禁用操作)
 * - DISABLED → ACTIVE (重新启用)
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
enum class SpaceStatusEnum {

    /**
     * 正常状态
     */
    ACTIVE,

    /**
     * 暂停状态
     */
    SUSPENDED,

    /**
     * 禁用状态
     */
    DISABLED;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    /**
     * 是否可以正常使用
     */
    fun isActive(): Boolean = this == ACTIVE

    /**
     * 是否被暂停
     */
    fun isSuspended(): Boolean = this == SUSPENDED

    /**
     * 是否被禁用
     */
    fun isDisabled(): Boolean = this == DISABLED

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): SpaceStatusEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }
    }
}
