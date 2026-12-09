package net.uiam.audit.domain.req

/**
 * 审计日志自然语言查询请求（audit-nl-query P8）
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class AuditNaturalQueryReq(
    /** 自然语言问题，例如「昨天谁在反复登录失败」 */
    val question: String
)
