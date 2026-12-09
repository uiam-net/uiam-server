package net.uiam.audit.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotNull
import java.time.LocalDate

/**
 * 登记离职信号请求（employee-risk-profiling P16）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
data class CreateDepartureSignalReq(
    /** 最后工作日 */
    @field:NotNull(message = "最后工作日不能为空")
    @field:JsonProperty("last_working_date")
    val lastWorkingDate: LocalDate? = null,

    /** 来源：MANUAL（默认）/ HR_CONNECTOR */
    @field:JsonProperty("source")
    val source: String? = null,

    /** 备注（如 HR 单号） */
    @field:JsonProperty("note")
    val note: String? = null
)
