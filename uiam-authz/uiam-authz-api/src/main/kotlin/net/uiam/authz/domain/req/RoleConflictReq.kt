package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 创建角色互斥约束请求（RBAC2 SoD 管理契约）
 *
 * 角色以 uuid 引用；作用域取请求上下文租户（系统租户可建 tenant_id=0 全局约束）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class CreateRoleConflictReq(

    /** 角色 A uuid */
    @field:NotBlank
    @field:JsonProperty("role_a_uuid")
    val roleAUuid: String,

    /** 角色 B uuid */
    @field:NotBlank
    @field:JsonProperty("role_b_uuid")
    val roleBUuid: String,

    /** 约束类型：SSD / DSD */
    @field:NotBlank
    @field:JsonProperty("conflict_type")
    val conflictType: String,

    /** 约束说明（SoD 业务理由） */
    @field:Size(max = 500)
    @field:JsonProperty("description")
    val description: String? = null,
)

/**
 * 更新角色互斥约束请求（uuid 由路径给出；角色对不可改，删除后重建）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class UpdateRoleConflictReq(

    /** 约束类型：SSD / DSD */
    @field:NotBlank
    @field:JsonProperty("conflict_type")
    val conflictType: String,

    /** 约束说明（SoD 业务理由） */
    @field:Size(max = 500)
    @field:JsonProperty("description")
    val description: String? = null,

    /** 是否启用 */
    @field:JsonProperty("enabled")
    val enabled: Boolean = true,
)
