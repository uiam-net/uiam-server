package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonAlias
import com.fasterxml.jackson.annotation.JsonProperty

import jakarta.validation.constraints.NotEmpty
import jakarta.validation.constraints.Size

/**
 * 批量更新租户状态请求
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
data class TenantStatusBatchUpdateReq(
    /**
     * 租户ID列表
     */
    @field:NotEmpty(message = "租户ID列表不能为空")
    @field:Size(min = 1, max = 100, message = "批量更新数量必须在1-100之间")
    /** 逐条更新项（R3 §1.1 batch-update 形态） */
    @field:NotEmpty(message = "租户ID列表不能为空")
    @field:Size(min = 1, max = 100, message = "批量更新数量必须在1-100之间")
    @field:JsonProperty("items")
    val items: List<Item>,

    /**
     * 更新原因（可选）
     */
    @field:JsonProperty("reason")
    val reason: Long? = null
) {
    /**
     * 单条更新项
     */
    data class Item(
        /** 租户 uuid */
        @field:JsonProperty("uuid")
        @field:JsonAlias("id")
        val uuid: String,

        /** 目标状态（0-禁用，1-启用） */
        @field:JsonProperty("status")
        val status: Int
    )
}
