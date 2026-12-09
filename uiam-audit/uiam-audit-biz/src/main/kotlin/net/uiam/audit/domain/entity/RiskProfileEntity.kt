package net.uiam.audit.domain.entity

import java.time.OffsetDateTime

/**
 * 成员风险画像实体（employee-risk-profiling P16）。
 *
 * 每成员一行，由风险引擎 upsert；signals 为 JSON 字符串（jOOQ 对 JSON 列
 * 强制 String，读写经应用层 JsonMapper 序列化）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
data class RiskProfileEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long = 0,
    var spaceId: Long = 0,
    var membershipId: Long = 0,
    /** 用户名快照（列表可读性） */
    var username: String? = null,
    /** 当前风险分（0-100） */
    var currentScore: Int = 0,
    /** 风险等级：LOW/MEDIUM/HIGH/CRITICAL */
    var riskLevel: String = "LOW",
    /** 信号明细 JSON 数组字符串 */
    var signals: String? = null,
    var lastEventAt: OffsetDateTime? = null,
    var computedAt: OffsetDateTime? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null
)
