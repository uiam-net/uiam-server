package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 创建 ABAC 策略请求（多模型权限系统管理契约）
 *
 * 作用域由请求上下文决定：带 X-Space-Id → 空间策略；否则租户全局。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class CreateAbacPolicyReq(

    /** 策略名（作用域内唯一） */
    @field:NotBlank
    @field:Size(max = 100)
    @field:JsonProperty("name")
    val name: String,

    /** 策略描述 */
    @field:Size(max = 500)
    @field:JsonProperty("description")
    val description: String? = null,

    /** 效果：PERMIT / DENY */
    @field:NotBlank
    @field:JsonProperty("effect")
    val effect: String,

    /** 动作/权限码（支持尾部 * 通配） */
    @field:NotBlank
    @field:Size(max = 100)
    @field:JsonProperty("action")
    val action: String,

    /** 资源类型（null=任意） */
    @field:Size(max = 50)
    @field:JsonProperty("resource_type")
    val resourceType: String? = null,

    /** SpEL 条件（null=恒真） */
    @field:JsonProperty("condition")
    val condition: String? = null,

    /** 是否启用（默认 true） */
    @field:JsonProperty("enabled")
    val enabled: Boolean = true,
)

/**
 * 更新 ABAC 策略请求（全量更新；uuid 由路径给出）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class UpdateAbacPolicyReq(

    @field:NotBlank
    @field:Size(max = 100)
    @field:JsonProperty("name")
    val name: String,

    @field:Size(max = 500)
    @field:JsonProperty("description")
    val description: String? = null,

    @field:NotBlank
    @field:JsonProperty("effect")
    val effect: String,

    @field:NotBlank
    @field:Size(max = 100)
    @field:JsonProperty("action")
    val action: String,

    @field:Size(max = 50)
    @field:JsonProperty("resource_type")
    val resourceType: String? = null,

    @field:JsonProperty("condition")
    val condition: String? = null,

    @field:JsonProperty("enabled")
    val enabled: Boolean = true,
)
