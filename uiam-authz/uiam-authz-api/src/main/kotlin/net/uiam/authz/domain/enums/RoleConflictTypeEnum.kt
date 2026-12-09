package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 角色互斥约束类型枚举（RBAC2 职责分离，NIST RBAC 标准 SSD/DSD）
 *
 * - [SSD]（Static SoD）：静态职责分离——两个角色不允许同时分配给同一主体，
 *   分配通道（assignToUser 等）直接拒绝；
 * - [DSD]（Dynamic SoD）：动态职责分离——两个角色可以同时持有，但同一会话
 *   （JWT authorities 组装）只能激活其一，激活期保留 level 更高者。
 *
 * 存储值与 `authz_role_conflicts.conflict_type` 列对齐（小写）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
enum class RoleConflictTypeEnum(
    /** 存储码（authz_role_conflicts.conflict_type 列值） */
    val code: String,
) {

    /** 静态职责分离：分配时拒绝 */
    SSD("ssd"),

    /** 动态职责分离：激活（token 组装）时过滤 */
    DSD("dsd"),
    ;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): RoleConflictTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从存储值解析（忽略大小写）；非法值返回 null
         */
        fun fromCode(value: String?): RoleConflictTypeEnum? {
            return entries.find { it.code.equals(value, ignoreCase = true) }
        }
    }
}
