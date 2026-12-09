package net.uiam.audit.domain.entity

import java.time.OffsetDateTime

/**
 * 成员风险标签实体（employee-risk-profiling P16）。
 *
 * 每 (tenant, member, label_code) 一行；规则命中刷新，未命中自动摘除
 * （active=false + cleared_at）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
data class RiskLabelEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long = 0,
    var spaceId: Long = 0,
    var membershipId: Long = 0,
    /** 用户名快照（列表可读性） */
    var username: String? = null,
    /** 标签代码（MemberRiskLabelEnum code） */
    var labelCode: String = "",
    /** 来源：RULE / MANUAL */
    var source: String = "RULE",
    /** 挂标原因（人可读） */
    var reason: String? = null,
    /** 证据快照 JSON 字符串 */
    var evidence: String? = null,
    var active: Boolean = true,
    var raisedAt: OffsetDateTime? = null,
    var clearedAt: OffsetDateTime? = null,
    var expiresAt: OffsetDateTime? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null
)
