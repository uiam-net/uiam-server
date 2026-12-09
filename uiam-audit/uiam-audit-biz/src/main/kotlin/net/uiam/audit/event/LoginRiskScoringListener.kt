package net.uiam.audit.event

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.event.EventListener
import org.springframework.stereotype.Component
import net.uiam.audit.service.impl.RiskProfileService
import net.uiam.authn.domain.event.AccountLockoutEvent
import net.uiam.authn.domain.event.LoginSucceededEvent
import net.uiam.authn.domain.event.SessionRenewedEvent

/**
 * 登录风险评分监听器（employee-risk-profiling P16）。
 *
 * P11/P15 同款解耦：同步 @EventListener + runCatching，评分失败绝不影响
 * 登录主流程。消费 LoginSucceededEvent / AccountLockoutEvent / SessionRenewedEvent，
 * 喂给 [RiskProfileService] 做信号评估、画像 upsert 与规则标签同步。
 *
 * 会话续期（post-login ITDR）：refresh_token 续期不落 security_login_attempts，
 * 基线不受污染；续期 IP/UA 对登录基线评估——token 被盗用后攻击者凭 refresh 链
 * 续命，新 IP 续期是经典盗用信号。
 *
 * 注意：本监听器只负责"评分与画像"，登录类告警（brute_force/abnormal_location）
 * 仍由既有专属监听器落 security_alerts，避免同一事件双重告警。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Component
class LoginRiskScoringListener(
    private val riskProfileService: RiskProfileService,
    @Value("\${uiam.security.risk-profiling.enabled:true}")
    private val enabled: Boolean = true
) {

    private val logger = LoggerFactory.getLogger(LoginRiskScoringListener::class.java)

    @EventListener
    fun onLoginSucceeded(event: LoginSucceededEvent) {
        if (!enabled) {
            return
        }
        val tenantId = event.tenantId ?: return
        val membershipId = event.identityId ?: return
        runCatching {
            riskProfileService.applyLoginEvent(
                tenantId = tenantId,
                membershipId = membershipId,
                clientIp = event.clientIp,
                userAgent = event.userAgent,
                occurredAt = event.occurredAt,
                loginType = event.loginType?.code,
                provider = event.provider
            )
        }.onFailure {
            logger.warn("登录风险评分失败 username={} err={}", event.username, it.message)
        }
    }

    @EventListener
    fun onSessionRenewed(event: SessionRenewedEvent) {
        if (!enabled) {
            return
        }
        val tenantId = event.tenantId ?: return
        val membershipId = event.membershipId ?: return
        runCatching {
            riskProfileService.applyLoginEvent(
                tenantId = tenantId,
                membershipId = membershipId,
                clientIp = event.clientIp,
                userAgent = event.userAgent,
                occurredAt = event.occurredAt
            )
        }.onFailure {
            logger.warn("会话续期风险评分失败 membershipId={} err={}", event.membershipId, it.message)
        }
    }

    @EventListener
    fun onAccountLockout(event: AccountLockoutEvent) {
        if (!enabled) {
            return
        }
        val tenantId = event.tenantId ?: return
        runCatching {
            riskProfileService.applyLockoutEvent(
                tenantId = tenantId,
                identifier = event.identifier,
                failureCount = event.failureCount,
                occurredAt = event.occurredAt
            )
        }.onFailure {
            logger.warn("锁定风险评分失败 identifier={} err={}", event.identifier, it.message)
        }
    }
}
