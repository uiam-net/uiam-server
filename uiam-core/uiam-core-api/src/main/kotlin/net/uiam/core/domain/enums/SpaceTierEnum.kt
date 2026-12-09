package net.uiam.core.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 空间分级枚举
 *
 * 控制空间的 Console 访问权限和内置角色集。
 * - system/tenant 创建时固定，不可修改
 * - workspace/resource 可互转
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class SpaceTierEnum(
    val code: String,
    val displayName: String,
    val description: String,
    val canAccessConsole: Boolean,
    val canSwitchSpace: Boolean,
    val isFixed: Boolean
) {

    /**
     * 系统管理空间
     *
     * - 系统租户的默认空间，平台管理专用
     * - 可访问 Console，可切换空间
     * - 创建时固定，不可修改
     */
    SYSTEM(
        code = "system",
        displayName = "系统管理",
        description = "系统租户的默认空间，平台管理专用",
        canAccessConsole = true,
        canSwitchSpace = true,
        isFixed = true
    ),

    /**
     * 租户管理空间
     *
     * - 普通租户的默认空间，租户管理入口
     * - 可访问 Console，可切换空间
     * - 创建时固定，不可修改
     */
    TENANT(
        code = "tenant",
        displayName = "租户管理",
        description = "普通租户的默认空间，租户管理入口",
        canAccessConsole = true,
        canSwitchSpace = true,
        isFixed = true
    ),

    /**
     * 工作空间
     *
     * - 附加空间（带 Console），生产工作区
     * - 可访问 Console，不可切换空间
     * - 可与 resource 互转
     */
    WORKSPACE(
        code = "workspace",
        displayName = "工作空间",
        description = "附加空间（带 Console），生产工作区",
        canAccessConsole = true,
        canSwitchSpace = false,
        isFixed = false
    ),

    /**
     * 资源空间
     *
     * - 附加空间（无 Console），纯 API 认证
     * - 不可访问 Console，不可切换空间
     * - 可与 workspace 互转
     */
    RESOURCE(
        code = "resource",
        displayName = "资源空间",
        description = "附加空间（无 Console），纯 API 认证",
        canAccessConsole = false,
        canSwitchSpace = false,
        isFixed = false
    );

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): SpaceTierEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析枚举
         */
        fun fromCode(code: String?): SpaceTierEnum? {
            return code?.let { c ->
                entries.find { it.code.equals(c, ignoreCase = true) }
            }
        }

        /**
         * 验证分级是否有效
         */
        fun isValid(code: String?): Boolean {
            return fromCode(code) != null
        }
    }

    /**
     * 是否是系统管理空间
     */
    fun isSystem(): Boolean = this == SYSTEM

    /**
     * 是否是租户管理空间
     */
    fun isTenant(): Boolean = this == TENANT

    /**
     * 是否是工作空间
     */
    fun isWorkspace(): Boolean = this == WORKSPACE

    /**
     * 是否是资源空间
     */
    fun isResource(): Boolean = this == RESOURCE
}
