package net.uiam.audit.domain.entity

import java.time.LocalDate
import java.time.OffsetDateTime

/**
 * 离职信号实体（employee-risk-profiling P16）。
 *
 * 撤销监控 = 软删除（deleted_at 置时间）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
data class DepartureSignalEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long = 0,
    var spaceId: Long = 0,
    var membershipId: Long = 0,
    /** 最后工作日 */
    var lastWorkingDate: LocalDate? = null,
    /** 来源：MANUAL / HR_CONNECTOR */
    var source: String = "MANUAL",
    var note: String? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null
)
