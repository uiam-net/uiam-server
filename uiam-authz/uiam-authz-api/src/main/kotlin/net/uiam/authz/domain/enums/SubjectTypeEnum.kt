package net.uiam.authz.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 主体类型枚举
 *
 * P1 机器主体扩展：新增 [MACHINE] 值。服务账号（SERVICE_ACCOUNT membership）
 * 的角色绑定不再伪装成 USER，而是用 MACHINE 标记，便于审计与未来 Agent 扩展。
 *
 * 历史数据兼容：现存的服务账号角色行仍是 `subject_type=USER`，查询路径用
 * `{USER, MACHINE}` 集合匹配，故旧数据无需迁移即可继续命中。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class SubjectTypeEnum {

    /**
     * 用户（自然人 membership）
     */
    USER,

    /**
     * 组织
     */
    ORGANIZATION,

    /**
     * 用户组
     */
    GROUP,

    /**
     * 机器主体（P1）：OAuth2 client_credentials 服务账号、S2S 客户端。
     *
     * `subject_id` 指向服务账号的 `identity_memberships.id`（与 USER 一致），
     * 故角色加载、权限解析可与 USER 共用同一套 membership-keyed 路径。
     * 不同于 USER 的地方仅在语义标记——便于区分"这个角色是给人还是给机器的"，
     * 以及为 P2 的 delegation chain / tool-level 权限预留扩展点。
     *
     * 注意：`AGENT`（真正的 AI agent，需要委托链）留待后续，当前 S2S 场景用 MACHINE。
     */
    MACHINE;

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = name.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): SubjectTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从字符串解析主体类型
         */
        fun fromString(value: String?): SubjectTypeEnum? {
            return entries.find { it.name.equals(value, ignoreCase = true) }
        }

        /**
         * 能持有直接角色绑定的主体类型集合（USER + MACHINE）。
         *
         * 用于 [net.uiam.authz.repository.SubjectRoleRepository] 等
         * 角色加载查询，避免在每个查询点重复写字面量集合。
         * ORGANIZATION/GROUP 走独立路径（组继承），不在此列。
         */
        val DIRECT_ROLE_SUBJECT_TYPES: Set<SubjectTypeEnum> = setOf(USER, MACHINE)
    }
}
