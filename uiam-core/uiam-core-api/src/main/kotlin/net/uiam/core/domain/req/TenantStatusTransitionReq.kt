package net.uiam.core.domain.req

import net.uiam.core.domain.enums.TenantStatusEnum
import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotNull

/**
 * 租户状态转换请求
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
data class TenantStatusTransitionReq(
    /**
     * 目标状态
     */
    @field:NotNull(message = "目标状态不能为空")
    @field:JsonProperty("target_status")
    val targetStatus: TenantStatusEnum,

    /**
     * 转换原因（可选）
     */
    @field:JsonProperty("reason")
    val reason: Long? = null
)
