package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank

/**
 * 绑定空间授权模型请求（多模型权限系统管理契约）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class BindAuthzModelReq(

    /** 模型：rbac / abac / acl */
    @field:NotBlank
    @field:JsonProperty("model")
    val model: String,
)
