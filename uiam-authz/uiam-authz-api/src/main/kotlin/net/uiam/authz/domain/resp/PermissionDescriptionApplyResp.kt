package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/** 应用描述建议的逐条结果（形态对齐 PermissionBatchImportResp） */
data class PermissionDescriptionApplyResp(
    @field:JsonProperty("total")
    val total: Int,

    @field:JsonProperty("updated")
    val updated: Int,

    @field:JsonProperty("failed")
    val failed: Int,

    @field:JsonProperty("items")
    val items: List<Item>
) {
    /** 单条结果：UPDATED / FAILED */
    data class Item(
        @field:JsonProperty("permission_id")
        val permissionId: String,

        @field:JsonProperty("code")
        val code: String? = null,

        @field:JsonProperty("status")
        val status: String,

        @field:JsonProperty("message")
        val message: String? = null
    )
}
