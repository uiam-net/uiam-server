package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 岗位账号转移记录实体
 *
 * 记录岗位账号（POSITION 类型 Membership）的持有人变更历史，用于审计追溯。
 *
 * @author UIAM Team
 * @since 2026-04-21
 */
data class AccountTransferEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 岗位账号 Membership ID */
    var membershipId: Long? = null,

    /** 原持有人 Identity ID */
    var fromIdentityId: Long? = null,

    /** 新持有人 Identity ID */
    var toIdentityId: Long? = null,

    /** 转移原因 */
    var transferReason: String? = null,

    /** 操作人 Membership ID */
    var operatedBy: Long? = null,

    var createdAt: OffsetDateTime? = null
)
