package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

import jakarta.validation.constraints.Min

/**
 * 调整租户配额请求
 *
 * @author UIAM Team
 */
data class TenantQuotaAdjustReq(
    /** 用户配额调整（-1表示无限制） */
    @field:Min(message = "用户配额不能小于-1", value = -1)
    @field:JsonProperty("quota_users")
    val quotaUsers: Int? = null,

    /** 空间配额调整（-1表示无限制） */
    @field:Min(message = "空间配额不能小于-1", value = -1)
    @field:JsonProperty("quota_spaces")
    val quotaSpaces: Int? = null,

    /** 调整原因 */
    @field:JsonProperty("reason")
    val reason: Long? = null
)
