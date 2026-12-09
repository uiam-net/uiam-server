package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 租户配额响应 DTO
 *
 * @author UIAM Team
 */
data class TenantQuotaResp(
    /** 租户ID */
    @field:JsonProperty("tenant_id")
    val tenantId: String? = null,

    /** 租户代码 */
    @field:JsonProperty("tenant_code")
    val tenantCode: String? = null,

    /** 租户名称 */
    @field:JsonProperty("tenant_name")
    val tenantName: String? = null,

    /** 用户配额（-1表示无限制） */
    @field:JsonProperty("quota_users")
    val quotaUsers: Int = -1,

    /** 当前用户数 */
    @field:JsonProperty("current_users")
    val currentUsers: Int = 0,

    /** 剩余用户配额 */
    @field:JsonProperty("remaining_users")
    val remainingUsers: Int = 0,

    /** 是否可以添加新用户 */
    @field:JsonProperty("can_add_users")
    val canAddUsers: Boolean = true,

    /** 空间配额（-1表示无限制） */
    @field:JsonProperty("quota_spaces")
    val quotaSpaces: Int = -1,

    /** 当前空间数 */
    @field:JsonProperty("current_spaces")
    val currentSpaces: Int = 0,

    /** 剩余空间配额 */
    @field:JsonProperty("remaining_spaces")
    val remainingSpaces: Int = 0,

    /** 是否可以创建新空间 */
    @field:JsonProperty("can_add_spaces")
    val canAddSpaces: Boolean = true,

    /** 配额使用百分比 */
    @field:JsonProperty("quota_usage_percentage")
    val quotaUsagePercentage: Double = 0.0
)
