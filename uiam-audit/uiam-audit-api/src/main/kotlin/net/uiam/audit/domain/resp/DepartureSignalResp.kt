package net.uiam.audit.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.time.LocalDate
import java.time.OffsetDateTime

/**
 * 离职信号响应（employee-risk-profiling P16）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
data class DepartureSignalResp(
    /** 信号 uuid（对外唯一标识） */
    @field:JsonProperty("id")
    val id: String,

    /** 成员 membership uuid */
    @field:JsonProperty("member_id")
    val memberId: String,

    /** 用户名快照 */
    @field:JsonProperty("username")
    val username: String? = null,

    /** 最后工作日（监控窗口 = 登记起 ~ 最后工作日 + 宽限期） */
    @field:JsonProperty("last_working_date")
    val lastWorkingDate: LocalDate,

    /** 来源：MANUAL-人工登记 / HR_CONNECTOR-HR 系统同步 */
    @field:JsonProperty("source")
    val source: String,

    /** 备注（如 HR 单号） */
    @field:JsonProperty("note")
    val note: String? = null,

    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime? = null,

    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime? = null
)
