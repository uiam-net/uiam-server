package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import java.io.Serializable

/**
 * 访问申请创建请求（access-request S7，用户面给自己申请角色）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
data class AccessRequestCreateReq(

    /** 申请的角色 uuid */
    @field:NotBlank
    @field:JsonProperty("role_uuid")
    val roleUuid: String = "",

    /** 申请理由（审批人裁定的主要依据） */
    @field:NotBlank
    @field:Size(max = 500)
    @field:JsonProperty("justification")
    val justification: String = "",

    /** 目标主体类型：USER（默认）或 AGENT */
    @field:JsonProperty("target_subject_type")
    val targetSubjectType: String = "USER",

    /** 目标成员 uuid（为 AGENT 或代他人申请 JIT 时必填；省略则默认为申请人本人） */
    @field:JsonProperty("target_membership_uuid")
    val targetMembershipUuid: String? = null,

    /** JIT 限时提权时长（分钟，1..43200；省略表示永久角色申请） */
    @field:JsonProperty("duration_minutes")
    val durationMinutes: Long? = null,
) : Serializable
