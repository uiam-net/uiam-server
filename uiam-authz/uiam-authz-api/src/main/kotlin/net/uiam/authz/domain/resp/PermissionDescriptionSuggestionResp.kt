package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/** 权限描述 AI 生成建议（仅返回给前端预览，不落库；应用走 /descriptions/apply） */
data class PermissionDescriptionSuggestionResp(
    @field:JsonProperty("total")
    val total: Int,

    @field:JsonProperty("generated")
    val generated: Int,

    @field:JsonProperty("failed")
    val failed: Int,

    @field:JsonProperty("items")
    val items: List<Item>
) {
    /** 单条建议：GENERATED（含建议文本）/ FAILED（含原因） */
    data class Item(
        @field:JsonProperty("permission_id")
        val permissionId: String,

        @field:JsonProperty("code")
        val code: String,

        @field:JsonProperty("name")
        val name: String,

        @field:JsonProperty("suggested_description")
        val suggestedDescription: String? = null,

        @field:JsonProperty("status")
        val status: String,

        @field:JsonProperty("message")
        val message: String? = null
    )
}
