package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

import jakarta.validation.constraints.Min

/**
 * 续费租户请求
 *
 * @author UIAM Team
 */
data class TenantRenewReq(
    /** 续费天数（30天起，最长5年） */
    @field:Min(message = "续费天数不能少于30天", value = 30)
    @field:JsonProperty("days")
    val days: Int,

    /** 续费备注 */
    @field:JsonProperty("remark")
    val remark: String? = null
)
