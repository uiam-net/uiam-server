package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 批量更新用户状态响应
 *
 * @author UIAM Team
 * @since 2026-02-17
 */
data class UserStatusBatchUpdateResp(
    @field:JsonProperty("count")
    val count: Int,
    @field:JsonProperty("status")
    val status: Int
)
