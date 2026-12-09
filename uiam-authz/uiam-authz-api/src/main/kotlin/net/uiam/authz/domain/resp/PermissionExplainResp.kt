package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/** 用户权限解释响应（LLM 生成的只读说明，非授权决策） */
data class PermissionExplainResp(
    @field:JsonProperty("user_id")
    val userId: String,

    @field:JsonProperty("user_name")
    val userName: String,

    @field:JsonProperty("explanation")
    val explanation: String,

    @field:JsonProperty("disclaimer")
    val disclaimer: String
)
