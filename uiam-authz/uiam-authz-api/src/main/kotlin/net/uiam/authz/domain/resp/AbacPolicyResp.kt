package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.LocalDateTime

/**
 * ABAC 属性策略（多模型权限系统管理契约）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AbacPolicyResp(

    /** 策略 uuid */
    @field:JsonProperty("uuid")
    val uuid: String? = null,

    /** 绑定空间（null=租户全局策略） */
    @field:JsonProperty("space")
    val space: AuthzSpaceBrief? = null,

    /** 策略名 */
    @field:JsonProperty("name")
    val name: String? = null,

    /** 策略描述 */
    @field:JsonProperty("description")
    val description: String? = null,

    /** 效果：PERMIT / DENY */
    @field:JsonProperty("effect")
    val effect: String? = null,

    /** 动作/权限码（支持尾部 * 通配） */
    @field:JsonProperty("action")
    val action: String? = null,

    /** 资源类型（null=任意） */
    @field:JsonProperty("resource_type")
    val resourceType: String? = null,

    /** SpEL 条件（null=恒真） */
    @field:JsonProperty("condition")
    val condition: String? = null,

    /** 是否启用 */
    @field:JsonProperty("enabled")
    val enabled: Boolean? = null,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    val createdAt: LocalDateTime? = null,
) : Serializable
