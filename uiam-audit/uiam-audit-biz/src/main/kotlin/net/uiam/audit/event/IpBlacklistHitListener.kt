package net.uiam.audit.event

import org.slf4j.LoggerFactory
import org.springframework.context.event.EventListener
import org.springframework.stereotype.Component
import net.uiam.authn.domain.event.IpBlacklistHitEvent
import net.uiam.audit.service.impl.SecurityAlertServiceImpl

/**
 * IP 黑名单命中 → 告警监听器（ip-blacklist-enforcement P6）
 *
 * 监听 authn 侧登录拦截发布的 [IpBlacklistHitEvent]，落 `ip_blacklist_hit` 告警
 * （P4 同款解耦：authn 不依赖 audit，跨模块走 Spring 事件；同步 @EventListener +
 * runCatching——登录链路无事务，告警写入失败绝不影响拦截主流程）。
 *
 * tenantId 透传：有租户上下文归租户；无（跨租户发现路径）落全局哨兵 0。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Component
class IpBlacklistHitListener(
    private val securityAlertService: SecurityAlertServiceImpl
) {

    private val logger = LoggerFactory.getLogger(IpBlacklistHitListener::class.java)

    @EventListener
    fun onIpBlacklistHit(event: IpBlacklistHitEvent) {
        runCatching {
            securityAlertService.recordIpBlacklistHit(
                clientIp = event.clientIp,
                userAgent = event.userAgent,
                username = event.identifier,
                detail = "命中黑名单规则「${event.ruleName ?: "未命名"}」(${event.matchedRule})",
                tenantId = event.tenantId
            )
        }.onFailure {
            logger.warn("记录 ip_blacklist_hit 告警失败 clientIp={} err={}", event.clientIp, it.message)
        }
    }
}
