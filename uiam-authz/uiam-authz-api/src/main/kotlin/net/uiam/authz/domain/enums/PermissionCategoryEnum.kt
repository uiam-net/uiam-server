package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 权限分类枚举
 *
 * 与数据库 authz_permissions.category 字段对应，存储小写字符串。
 *
 * 层级关系：system > tenant > space > custom
 * - system: 系统管理员专用（租户管理、全局配置、系统监控等）
 * - tenant: 租户级操作（空间管理、租户设置、运维页面、定时任务等）
 * - space: 空间级操作（用户/角色/权限/组织/应用/连接器等）
 * - custom: 用户自定义（为接入应用创建的业务权限，空间内隔离）
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class PermissionCategoryEnum(val code: String, val description: String) {


    /** 系统级 — 仅系统管理员可见 */
    SYSTEM("system", "系统级"),

    /** 租户级 — 租户管理员可见 */
    TENANT("tenant", "租户级"),

    /** 空间级 — 空间内可用 */
    SPACE("space", "空间级"),

    /** 自定义 — 用户为接入应用创建的业务权限 */
    CUSTOM("custom", "自定义");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): PermissionCategoryEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        private val map = entries.associateBy { it.code }

        fun fromCode(code: String): PermissionCategoryEnum? = map[code]

        /** 非系统管理员可见的分类 */
        fun getNonSystemCategories(): List<PermissionCategoryEnum> = entries.filter { it != SYSTEM }
    }
}
