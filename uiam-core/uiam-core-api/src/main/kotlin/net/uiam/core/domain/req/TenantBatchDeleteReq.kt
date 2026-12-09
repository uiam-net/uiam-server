package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonAlias
import com.fasterxml.jackson.annotation.JsonProperty

import jakarta.validation.constraints.NotEmpty
import jakarta.validation.constraints.Size

/**
 * 批量删除租户请求
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
data class TenantBatchDeleteReq(
    /**
     * 租户ID列表
     */
    @field:NotEmpty(message = "租户ID列表不能为空")
    @field:Size(min = 1, max = 100, message = "批量删除数量必须在1-100之间")
    /** 租户 uuid 列表（R3 §1.1 batch-delete 形态；旧键 ids 兼容读取） */
    @field:JsonProperty("uuids")
    @field:JsonAlias("ids")
    val uuids: List<String>,

    /**
     * 是否物理删除（true=物理删除，false=软删除）
     */
    @field:JsonProperty("physical_delete")
    val physicalDelete: Boolean = false,

    /**
     * 删除原因（可选）
     */
    @field:JsonProperty("reason")
    val reason: Long? = null
)
