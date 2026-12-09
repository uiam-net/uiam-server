package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.LocalDateTime

/**
 * 访问申请（access-request S7）。
 *
 * 一行 = 一次角色申请的治理留痕：申请人（MVP 恒为 target 本人）、目标角色、理由、
 * 审批裁定。批准即经既有 assignToUser 通道完成分配（同事务，失败整体回滚）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
data class AccessRequestResp(

    /** 申请 uuid */
    @field:JsonProperty("uuid")
    val uuid: String? = null,

    /** PENDING / APPROVED / REJECTED / CANCELLED */
    @field:JsonProperty("status")
    val status: String? = null,

    /** 申请的角色 */
    @field:JsonProperty("role")
    val role: RoleBrief? = null,

    /** 申请人（MVP 即目标成员本人） */
    @field:JsonProperty("requester")
    val requester: MemberRef? = null,

    /** 申请理由 */
    @field:JsonProperty("justification")
    val justification: String? = null,

    /** 审批人（未裁定为 null） */
    @field:JsonProperty("approver")
    val approver: MemberRef? = null,

    /** 裁定说明 */
    @field:JsonProperty("decision_note")
    val decisionNote: String? = null,

    /** 裁定时间 */
    @field:JsonProperty("decided_at")
    val decidedAt: LocalDateTime? = null,

    /** 申请时间 */
    @field:JsonProperty("created_at")
    val createdAt: LocalDateTime? = null,

    /** 目标主体类型（USER / AGENT） */
    @field:JsonProperty("target_subject_type")
    val targetSubjectType: String? = "USER",

    /** 目标成员 uuid（NULL 表示与 requester 相同） */
    @field:JsonProperty("target_membership_uuid")
    val targetMembershipUuid: String? = null,

    /** JIT 临时授权到期时间（NULL 表示永久） */
    @field:JsonProperty("expires_at")
    val expiresAt: LocalDateTime? = null,

    /** JIT 到期回收时间 */
    @field:JsonProperty("revoked_at")
    val revokedAt: LocalDateTime? = null,
) : Serializable {

    /** 角色简引 */
    data class RoleBrief(

        /** 角色 uuid */
        @field:JsonProperty("uuid")
        val uuid: String? = null,

        /** 角色码 */
        @field:JsonProperty("code")
        val code: String? = null,

        /** 角色名 */
        @field:JsonProperty("name")
        val name: String? = null,
    ) : Serializable

    /** 成员简引（uuid 键控 + 用户名快照） */
    data class MemberRef(

        /** 成员 uuid */
        @field:JsonProperty("uuid")
        val uuid: String? = null,

        /** 用户名（申请/审批时点快照） */
        @field:JsonProperty("username")
        val username: String? = null,
    ) : Serializable
}
