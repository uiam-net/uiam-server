package net.uiam.authn.domain.event

import java.time.OffsetDateTime

/**
 * 账户锁定事件（risk-alert-investigation P4）
 *
 * 密码登录失败计数达到锁定阈值（LoginSecurityProperties.maxAttempts）时由登录服务发布，
 * audit 侧监听后落 brute_force 安全告警。authn 不依赖 audit——跨模块走 Spring 事件解耦。
 *
 * tenantId 为可判定的租户内 id：单租户/租户选择路径有值（告警归租户），
 * 跨租户发现路径为 null（平台级信号，告警落全局哨兵 0）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class AccountLockoutEvent(
    /** 登录标识（用户名/邮箱/手机号） */
    val identifier: String,
    /** 可判定的租户内 id；跨租户路径为 null */
    val tenantId: Long?,
    /** 失败来源 IP（匿名请求上下文，可能为 null） */
    val clientIp: String?,
    /** 失败来源 User-Agent（可能为 null） */
    val userAgent: String?,
    /** 触发锁定时的失败计数（窗口内） */
    val failureCount: Int,
    /** 最后一次失败原因（与登录尝试流水一致，如"密码不匹配"/"账号不存在"） */
    val failureReason: String,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)
