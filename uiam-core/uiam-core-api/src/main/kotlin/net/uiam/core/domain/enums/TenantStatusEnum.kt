package net.uiam.core.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 租户状态枚举
 *
 * 定义租户的所有可能状态：
 * - ACTIVE: 正常状态，可以正常使用
 * - SUSPENDED: 暂停状态，被管理员暂停
 * - EXPIRED: 过期状态，超过有效期
 *
 * 状态转换规则：
 * - ACTIVE ←→ SUSPENDED (管理员操作)
 * - ACTIVE/SUSPENDED → EXPIRED (自动过期检测)
 *
 * @author UIAM Team
 * @since 2026-02-04
 */
enum class TenantStatusEnum {

    /**
     * 正常状态
     */
    ACTIVE,

    /**
     * 暂停状态
     */
    SUSPENDED,

    /**
     * 过期状态
     */
    EXPIRED;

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
     * 是否已过期
     */
    fun isExpired(): Boolean = this == EXPIRED

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): TenantStatusEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }
    }
}
