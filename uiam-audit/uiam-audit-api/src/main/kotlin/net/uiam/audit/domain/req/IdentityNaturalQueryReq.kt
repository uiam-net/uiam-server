package net.uiam.audit.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 身份域自然语言查询请求（identity-nl-query P17，只读不落库）。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
data class IdentityNaturalQueryReq(
    /** 管理员的自然语言问题 */
    @field:JsonProperty("question")
    val question: String
)
