package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 权限批量导入响应（逐条结果，供迁移脚本对账）
 *
 * @author UIAM Team
 * @since 2026-09-02
 */
data class PermissionBatchImportResp(
    @field:JsonProperty("total")
    val total: Int,

    @field:JsonProperty("created")
    val created: Int,

    /** 同 code 已存在被跳过（幂等重放） */
    @field:JsonProperty("existed")
    val existed: Int,

    @field:JsonProperty("failed")
    val failed: Int,

    @field:JsonProperty("items")
    val items: List<Item>
) {
    /**
     * 单条导入结果：CREATED / EXISTED / FAILED
     */
    data class Item(
        @field:JsonProperty("code")
        val code: String,

        @field:JsonProperty("status")
        val status: String,

        /** 权限 uuid（CREATED/EXISTED 时返回） */
        @field:JsonProperty("permission_id")
        val permissionId: String? = null,

        @field:JsonProperty("message")
        val message: String? = null
    )
}
