package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.LocalDateTime

/**
 * 角色互斥约束（RBAC2 SoD 管理契约）
 *
 * 一行 = 一个无序角色对的 SSD/DSD 互斥定义。角色用 uuid-only 简引对象，
 * 不暴露内部 Long id（对外契约）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class RoleConflictResp(

    /** 约束 uuid */
    @field:JsonProperty("uuid")
    val uuid: String? = null,

    /** 约束类型：SSD / DSD */
    @field:JsonProperty("conflict_type")
    val conflictType: String? = null,

    /** 角色 A（规范序较小的一方，展示无先后语义） */
    @field:JsonProperty("role_a")
    val roleA: RoleBrief? = null,

    /** 角色 B */
    @field:JsonProperty("role_b")
    val roleB: RoleBrief? = null,

    /** 约束说明（SoD 业务理由） */
    @field:JsonProperty("description")
    val description: String? = null,

    /** 是否启用 */
    @field:JsonProperty("enabled")
    val enabled: Boolean? = null,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    val createdAt: LocalDateTime? = null,
) : Serializable {

    /** 角色简引（uuid 键控） */
    data class RoleBrief(

        /** 角色 uuid */
        @field:JsonProperty("uuid")
        val uuid: String? = null,

        /** 角色码 */
        @field:JsonProperty("code")
        val code: String? = null,

        /** 角色名 */
        @field:JsonProperty("name")
        val name: String? = null,
    ) : Serializable
}
