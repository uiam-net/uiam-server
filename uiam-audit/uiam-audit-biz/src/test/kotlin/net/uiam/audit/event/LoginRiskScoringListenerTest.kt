package net.uiam.audit.event

import java.time.OffsetDateTime
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import net.uiam.audit.service.impl.RiskProfileService
import net.uiam.authn.domain.enums.LoginTypeEnum
import net.uiam.authn.domain.event.LoginSucceededEvent
import net.uiam.authn.domain.event.SessionRenewedEvent

/**
 * [LoginRiskScoringListener] 会话续期评分单测（Mockito，无 DB；P16 post-login ITDR 增量）。
 *
 * 全部用纯值 verify（不走参数匹配器）——applyLoginEvent 的非空 Long 入参配
 * any()/anyLong() 在 Kotlin 下有 NPE / 匹配器栈错位的坑。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@DisplayName("登录风险评分监听器 - 会话续期")
class LoginRiskScoringListenerTest {

    private val riskProfileService = mock(RiskProfileService::class.java)

    private fun newListener(enabled: Boolean = true) = LoginRiskScoringListener(
        riskProfileService = riskProfileService,
        enabled = enabled
    )

    @Test
    fun `续期事件喂给画像评分（透传 ip ua 与事件时间）`() {
        val occurredAt = OffsetDateTime.now()
        val event = SessionRenewedEvent(
            username = "alice",
            tenantId = 1L,
            membershipId = 42L,
            clientIp = "203.0.113.7",
            userAgent = "ua/1.0",
            occurredAt = occurredAt
        )

        newListener().onSessionRenewed(event)

        verify(riskProfileService).applyLoginEvent(
            tenantId = 1L,
            membershipId = 42L,
            clientIp = "203.0.113.7",
            userAgent = "ua/1.0",
            occurredAt = occurredAt
        )
    }

    @Test
    fun `登录成功事件转发通道与连接器（社交路径补盲，risk-scorer-spi）`() {
        val occurredAt = OffsetDateTime.now()
        val event = LoginSucceededEvent(
            identifier = "weapp:oX",
            username = "weapp-oX",
            tenantId = 10L,
            identityId = 77L,
            clientIp = "203.0.113.7",
            userAgent = "ua/1.0",
            loginType = LoginTypeEnum.SOCIAL,
            provider = "weapp",
            occurredAt = occurredAt
        )

        newListener().onLoginSucceeded(event)

        verify(riskProfileService).applyLoginEvent(
            tenantId = 10L,
            membershipId = 77L,
            clientIp = "203.0.113.7",
            userAgent = "ua/1.0",
            occurredAt = occurredAt,
            loginType = "SOCIAL",
            provider = "weapp"
        )
    }

    @Test
    fun `开关关闭时不评分`() {
        val event = SessionRenewedEvent(
            username = "alice",
            tenantId = 1L,
            membershipId = 42L,
            clientIp = "10.0.0.1",
            userAgent = "ua/1.0"
        )

        newListener(enabled = false).onSessionRenewed(event)

        verify(riskProfileService, never()).applyLoginEvent(
            tenantId = 1L,
            membershipId = 42L,
            clientIp = "10.0.0.1",
            userAgent = "ua/1.0",
            occurredAt = event.occurredAt
        )
    }

    @Test
    fun `缺租户或成员 id 时跳过评分`() {
        val noTenant = SessionRenewedEvent(username = "alice", tenantId = null, membershipId = 42L, clientIp = null, userAgent = null)
        val noMembership = SessionRenewedEvent(username = "alice", tenantId = 1L, membershipId = null, clientIp = null, userAgent = null)

        newListener().onSessionRenewed(noTenant)
        newListener().onSessionRenewed(noMembership)

        verify(riskProfileService, never()).applyLoginEvent(
            tenantId = 1L,
            membershipId = 42L,
            clientIp = null,
            userAgent = null,
            occurredAt = noTenant.occurredAt
        )
    }
}
