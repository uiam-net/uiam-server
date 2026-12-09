package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 存量用户批量导入响应（逐条结果，供迁移脚本回写外部对照列）
 *
 * @author UIAM Team
 * @since 2026-09-02
 */
data class UserBatchImportResp(
    /** 提交条数 */
    @field:JsonProperty("total")
    val total: Int,

    /** 新建条数 */
    @field:JsonProperty("created")
    val created: Int,

    /** 已存在（按 external_id 幂等命中）条数 */
    @field:JsonProperty("existed")
    val existed: Int,

    /** 失败条数 */
    @field:JsonProperty("failed")
    val failed: Int,

    /** 逐条结果，顺序与请求一致 */
    @field:JsonProperty("items")
    val items: List<Item>
) {
    /**
     * 单条导入结果
     *
     * status：CREATED=新建 / EXISTED=external_id 已存在（幂等重放）/ FAILED=该条失败（不影响其余条目）
     */
    data class Item(
        @field:JsonProperty("external_id")
        val externalId: String? = null,

        @field:JsonProperty("username")
        val username: String? = null,

        @field:JsonProperty("status")
        val status: String,

        /** membership uuid（CREATED/EXISTED 时返回，供外部系统回写对照） */
        @field:JsonProperty("membership_id")
        val membershipId: String? = null,

        @field:JsonProperty("message")
        val message: String? = null
    )
}
