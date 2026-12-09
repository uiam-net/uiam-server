package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 特殊角色枚举
 *
 * 系统内置的 3 个管理员角色，每个角色通过 allPermissionsScope 定义权限范围：
 * - system: 拥有所有权限（系统+租户+空间）
 * - tenant: 拥有租户+空间权限
 * - space:  拥有空间权限
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
enum class SpecialRoleEnum(
    val code: String,
    val displayName: String,
    val description: String,
    val level: Int,
    val allPermissionsScope: String
) {

    /**
     * 系统管理员
     * - Liquibase 初始化创建（tenant_id=0）
     * - 拥有所有权限，可管理整个平台
     */
    SYSTEM_ADMIN(
        code = "system_admin",
        displayName = "系统管理员",
        description = "系统管理员，负责系统级别管理",
        level = 999,
        allPermissionsScope = "system"
    ),

    /**
     * 租户管理员
     * - Liquibase 初始化创建模板（tenant_id=0）
     * - 拥有租户+空间权限，在当前租户上下文内生效
     */
    TENANT_ADMIN(
        code = "tenant_admin",
        displayName = "租户管理员",
        description = "租户管理员，管理租户内所有资源",
        level = 100,
        allPermissionsScope = "tenant"
    ),

    /**
     * 空间管理员
     * - Liquibase 初始化创建模板（tenant_id=0）
     * - 拥有空间级权限，管理当前空间
     */
    SPACE_ADMIN(
        code = "space_admin",
        displayName = "空间管理员",
        description = "管理本空间内的成员和应用",
        level = 50,
        allPermissionsScope = "space"
    );

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): SpecialRoleEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        private val map = entries.associateBy { it.code }
        fun fromCode(code: String): SpecialRoleEnum? = map[code]

        /**
         * scope 优先级排序（system > tenant > space）
         */
        fun scopeOrder(scope: String?): Int = when (scope) {
            "system" -> 3
            "tenant" -> 2
            "space" -> 1
            else -> 0
        }
    }
}
