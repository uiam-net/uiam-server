package net.uiam.authn.domain.resp

import java.time.OffsetDateTime

/**
 * 登录尝试流水摘要（risk-alert-investigation P4，跨模块读取面）
 *
 * 供 audit 侧告警 LLM 调查摘要装配时间线使用；内部服务 DTO（非 HTTP Resp，
 * tenantId 为内部 Long id，不出网）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class LoginAttemptSummary(
    /** 尝试时间 */
    val attemptTime: OffsetDateTime,
    /** 来源 IP（可能为 null：早期流水未记录） */
    val ipAddress: String?,
    /** 来源 User-Agent（可能为 null） */
    val userAgent: String?,
    /** 是否成功 */
    val success: Boolean,
    /** 失败原因（成功时为 null） */
    val failureReason: String?,
    /** 租户内 id；跨租户路径的失败行可能为 null/0 */
    val tenantId: Long?
)
