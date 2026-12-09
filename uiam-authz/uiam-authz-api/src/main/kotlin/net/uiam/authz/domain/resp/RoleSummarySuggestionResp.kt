package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/** 角色摘要建议响应（LLM 生成的角色描述建议，确认后经既有角色更新接口回写） */
data class RoleSummarySuggestionResp(
    @field:JsonProperty("role_id")
    val roleId: String,

    @field:JsonProperty("role_code")
    val roleCode: String,

    @field:JsonProperty("role_name")
    val roleName: String,

    @field:JsonProperty("suggested_description")
    val suggestedDescription: String? = null,

    @field:JsonProperty("status")
    val status: String,

    @field:JsonProperty("message")
    val message: String? = null
)
