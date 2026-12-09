package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 权限类型枚举
 *
 * 与数据库 authz_permissions.type 字段对应，存储小写字符串。
 *
 * - api: 标准 CRUD 接口权限（create/update/delete/list 等）
 * - menu: 页面可见性控制（view 类权限，决定菜单/页面是否展示）
 * - button: 页面内操作按钮控制（reset_password、revoke、sync 等特定动作）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class PermissionTypeEnum(val code: String, val description: String) {


    /** 接口权限 — 标准 CRUD 操作 */
    API("api", "接口"),

    /** 菜单权限 — 页面可见性控制 */
    MENU("menu", "菜单"),

    /** 按钮权限 — 页面内操作按钮 */
    BUTTON("button", "按钮");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): PermissionTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        private val map = entries.associateBy { it.code }

        fun fromCode(code: String): PermissionTypeEnum? = map[code]
    }
}
