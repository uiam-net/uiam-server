package net.uiam.audit.event

import org.slf4j.LoggerFactory
import org.springframework.context.event.EventListener
import org.springframework.stereotype.Component
import net.uiam.authn.domain.event.AccountLockoutEvent
import net.uiam.audit.service.impl.SecurityAlertServiceImpl

/**
 * 账户锁定 → brute_force 安全告警监听器（risk-alert-investigation P4）
 *
 * 监听 authn 侧登录失败达到锁定阈值发布的 [AccountLockoutEvent]，落 brute_force 告警
 * （此前 record 系方法零调用方，告警表无生产数据）。authn 不依赖 audit，跨模块走 Spring 事件。
 *
 * 用同步 @EventListener 而非 AFTER_COMMIT：登录链路无事务，且告警写入失败
 * 绝不影响登录主流程（runCatching 兜底）。
 *
 * tenantId 透传：单租户/租户选择路径有值（告警归租户）；跨租户发现路径为 null，
 * 告警落全局哨兵 0（平台级信号，sysv1 面 ops 可见）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Component
class SecurityAlertRecordListener(
    private val securityAlertService: SecurityAlertServiceImpl
) {

    private val logger = LoggerFactory.getLogger(SecurityAlertRecordListener::class.java)

    @EventListener
    fun onAccountLockout(event: AccountLockoutEvent) {
        runCatching {
            securityAlertService.recordBruteForce(
                username = event.identifier,
                clientIp = event.clientIp,
                userAgent = event.userAgent,
                detail = "连续失败 ${event.failureCount} 次触发账户锁定（原因：${event.failureReason}）",
                tenantId = event.tenantId
            )
        }.onFailure {
            logger.warn("记录 brute_force 告警失败 identifier={} err={}", event.identifier, it.message)
        }
    }
}
