package net.uiam.authn.domain.event

import java.time.OffsetDateTime

/**
 * 会话续期（refresh_token grant）成功事件（employee-risk-profiling P16 增量：post-login ITDR）
 *
 * refreshToken 成功签发新 token 后发布：access token 被盗用时攻击者可凭 refresh 链
 * 长期续命，续期请求来自新 IP/陌生环境是经典盗用信号。audit 侧监听喂给风险画像
 * 引擎（评分基线仍是登录流水——续期不落 security_login_attempts，不污染基线）。
 *
 * 仅人类成员发布（SA membership 不进员工画像）。authn 不依赖 audit——跨模块
 * 走 Spring 事件解耦（沿 LoginSucceededEvent 模式，监听器自兜底不影响刷新主流程）。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
data class SessionRenewedEvent(
    /** 续期成功的 username（membership.username，可能为 null） */
    val username: String?,
    /** 续期成员的租户内部 id；无法解析为 null */
    val tenantId: Long?,
    /** 续期成员的 membership 内部 id；旧 access 非 JWT/无 membership claim 时不发布 */
    val membershipId: Long?,
    /** 续期请求来源 IP */
    val clientIp: String?,
    /** 续期请求 User-Agent（可能为 null） */
    val userAgent: String?,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)
