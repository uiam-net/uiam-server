package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank

/** 用户权限解释请求（只读，不落库） */
data class PermissionExplainReq(
    /** 成员 uuid（identity_memberships.uuid） */
    @field:NotBlank(message = "成员 ID 不能为空")
    @field:JsonProperty("user_id")
    val userId: String
)
