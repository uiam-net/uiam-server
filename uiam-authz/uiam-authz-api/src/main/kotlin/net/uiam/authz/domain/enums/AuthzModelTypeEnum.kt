package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 授权模型类型枚举（多模型权限系统）
 *
 * 每个 space 可绑定一种授权模型（`tenant_spaces.authz_model`），绑定值即本枚举的
 * [code]（小写）。未绑定的存量空间经 DDL 默认值落为 [RBAC]，行为与历史完全一致。
 *
 * 新增模型（如未来的 ReBAC）：追加枚举值 + 新 `AuthorizationModel` 实现即可被
 * `PolicyDecisionService` 自动路由，无需改动判定入口。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
enum class AuthzModelTypeEnum(
    /** 存储与绑定值（小写），与 `tenant_spaces.authz_model` 列对齐 */
    val code: String,
) {

    /**
     * 经典 RBAC：适配存量 `authz_roles`/`authz_subject_roles` 体系（scope 通配、超管绕过原样保留）
     */
    RBAC("rbac"),

    /**
     * 属性策略：`authz_abac_policies` + 沙箱化 SpEL 条件，deny-override 组合
     */
    ABAC("abac"),

    /**
     * 资源级 ACL：`authz_acl_entries` 主体-资源直接授权，deny-override 组合
     */
    ACL("acl"),

    /**
     * 关系型 ReBAC：预留 OpenFGA 等关系图谱引擎 SPI 扩展点
     */
    REBAC("rebac"),
    ;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): AuthzModelTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从存储值解析（忽略大小写）；非法值返回 null（调用方回落 RBAC 或报错）
         */
        fun fromCode(value: String?): AuthzModelTypeEnum? {
            return entries.find { it.code.equals(value, ignoreCase = true) }
        }
    }
}
