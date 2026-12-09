package net.uiam.authn.domain.event

import java.time.OffsetDateTime

/**
 * IP 黑名单命中事件（ip-blacklist-enforcement P6）
 *
 * 账密登录入口来源 IP 命中启用中的黑名单规则并拒绝时发布，audit 侧监听落
 * `ip_blacklist_hit` 告警。authn 不依赖 audit——跨模块走 Spring 事件解耦。
 *
 * tenantId 为判定时已知的租户内 id（子域名/参数上下文或 loginWithTenant 解析结果）；
 * 无租户上下文时为 null（告警落全局哨兵 0）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class IpBlacklistHitEvent(
    /** 登录标识（用户名/邮箱/手机号，可能尚未可知） */
    val identifier: String?,
    /** 判定时已知的租户内 id；无租户上下文为 null */
    val tenantId: Long?,
    /** 命中的来源 IP */
    val clientIp: String?,
    /** 来源 User-Agent（可能为 null） */
    val userAgent: String?,
    /** 命中的规则文本（ipOrCidr 原文） */
    val matchedRule: String,
    /** 规则名称（可能为 null） */
    val ruleName: String?,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)
