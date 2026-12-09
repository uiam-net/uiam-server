package net.uiam.core.domain.enums.bridge

import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue

/**
 * 桥接实体类型（legacy ERP sidecar bridge）
 *
 * 与数据库 identity_source_bindings.entity_type / identity_source_writeback_outbox.entity_type
 * 字段对应，存储小写字符串。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class BridgeEntityType(val code: String) {

    /** 组织（ERP 部门树 → UIAM 组织结构） */
    ORG("org"),

    /** 用户 */
    USER("user"),

    /** SCIM 用户组（区别于组织结构）。 */
    GROUP("group"),

    /** 角色 */
    ROLE("role"),

    /** 权限 */
    PERMISSION("permission"),

    /** 直接角色分配（internal_id = authz_subject_roles.id） */
    ROLE_ASSIGNMENT("role_assignment");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code

    companion object {

        @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
        @JvmStatic
        fun fromWire(value: String?): BridgeEntityType? {
            if (value.isNullOrBlank()) return null
            return entries.find { it.wireValue().equals(value, ignoreCase = true) }
                ?: entries.find { it.name.equals(value, ignoreCase = true) }
        }
    }
}
