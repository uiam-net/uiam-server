package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 授权判定调试请求（多模型权限系统管理契约）
 *
 * 以当前登录者为主体，对给定动作/资源做一次判定并返回解释。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AuthzDecisionCheckReq(

    /** 动作/权限码 */
    @field:NotBlank
    @field:Size(max = 100)
    @field:JsonProperty("action")
    val action: String,

    /** 资源类型（默认 api） */
    @field:Size(max = 50)
    @field:JsonProperty("resource_type")
    val resourceType: String? = null,

    /** 资源 uuid（动作级检查可省略） */
    @field:JsonProperty("resource_uuid")
    val resourceUuid: String? = null,
)
