package net.uiam.authn.domain.req

import io.swagger.v3.oas.annotations.media.Schema
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Pattern
import jakarta.validation.constraints.Size

/**
 * Scope 目录请求契约（integration-scenarios 038/054）
 *
 * @author UIAM Team
 */
@Schema(description = "注册 Scope 请求")
data class ScopeCreateReq(
    @field:Schema(description = "Scope 代码", example = "crm.read", required = true)
    @field:NotBlank(message = "scope 代码不能为空")
    @field:Size(max = 100, message = "scope 代码长度不能超过100")
    @field:Pattern(
        regexp = "^[a-zA-Z][a-zA-Z0-9:._-]{0,99}$",
        message = "scope 代码仅允许字母数字与 : . _ -（字母开头）"
    )
    val code: String,

    @field:Schema(description = "Scope 名称", example = "CRM 只读", required = true)
    @field:NotBlank(message = "scope 名称不能为空")
    @field:Size(max = 100, message = "scope 名称长度不能超过100")
    val name: String,

    @field:Schema(description = "Scope 描述（语义/可调用 API 面）")
    @field:Size(max = 500, message = "scope 描述长度不能超过500")
    val description: String? = null
)

@Schema(description = "更新 Scope 请求（null = 不更新）")
data class ScopeUpdateReq(
    @field:Schema(description = "Scope 名称")
    @field:Size(max = 100, message = "scope 名称长度不能超过100")
    val name: String? = null,

    @field:Schema(description = "Scope 描述")
    @field:Size(max = 500, message = "scope 描述长度不能超过500")
    val description: String? = null
)
