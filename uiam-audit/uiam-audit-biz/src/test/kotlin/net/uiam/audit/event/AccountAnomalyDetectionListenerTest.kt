package net.uiam.audit.event

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import net.uiam.audit.domain.entity.SecurityAlertEntity
import net.uiam.audit.service.impl.SecurityAlertServiceImpl
import net.uiam.authn.domain.event.AccountSecurityChangedEvent
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import java.time.OffsetDateTime

/**
 * 账号异常检测监听器单测（纯 Mockito，account-anomaly S3）。
 *
 * 覆盖：开关门禁、MFA 移除立即告警、高频变更滑窗与重置、深夜变更与冷却、
 * username 反查与兜底、短路（每事件至多一条告警）、租户传递。
 */
class AccountAnomalyDetectionListenerTest {

    private val securityAlertService: SecurityAlertServiceImpl = mock(SecurityAlertServiceImpl::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)

    private val listener = AccountAnomalyDetectionListener(
        securityAlertService = securityAlertService,
        membershipRepository = membershipRepository,
        enabled = true
    )

    // Mockito 5 any()/anyLong() 对引用类型返回 null/装箱 —— 非空参数 elvis 占位（同 PrivilegeEscalationDetectionListenerTest）
    private fun anyStr(): String? = org.mockito.Mockito.any()
    private fun anyStrNN(): String = org.mockito.Mockito.any() ?: ""
    private fun anyLongNN(): Long = org.mockito.ArgumentMatchers.anyLong() ?: 0L
    private fun eqL(v: Long): Long = org.mockito.ArgumentMatchers.eq(v) ?: v

    private fun stubRecord() {
        `when`(
            securityAlertService.recordAccountAnomaly(anyStr(), anyStr(), anyStrNN(), anyLongNN())
        ).thenReturn(SecurityAlertEntity(id = 1L, uuid = "alert", alertType = "account_anomaly"))
    }

    private fun securityChange(
        changeType: String = "PASSWORD_CHANGED",
        userId: Long? = 42L,
        username: String? = null,
        detail: String? = null,
        tenantId: Long? = 100L,
        at: OffsetDateTime = OffsetDateTime.parse("2026-09-10T10:00:00+08:00")
    ): AccountSecurityChangedEvent = AccountSecurityChangedEvent(
        changeType = changeType,
        userId = userId,
        username = username,
        operatorId = 7L,
        operatorUsername = "operator",
        detail = detail,
        tenantId = tenantId,
        occurredAt = at
    )

    private fun verifySingleAlert(severity: String) {
        verify(securityAlertService, times(1)).recordAccountAnomaly(anyStr(), anyStr(), eqS(severity), anyLongNN())
    }

    private fun eqS(v: String): String = org.mockito.ArgumentMatchers.eq(v) ?: v

    @Test
    fun `disabled switch never alerts`() {
        val muted = AccountAnomalyDetectionListener(securityAlertService, membershipRepository, enabled = false)
        assertNotNull(muted)

        muted.onAccountSecurityChanged(securityChange(changeType = "MFA_FACTOR_REMOVED", detail = "TOTP"))

        verifyNoInteractions(securityAlertService)
    }

    @Test
    fun `mfa removal alerts high immediately`() {
        stubRecord()

        listener.onAccountSecurityChanged(securityChange(changeType = "MFA_FACTOR_REMOVED", detail = "TOTP"))

        verifySingleAlert("high")
    }

    @Test
    fun `password change in business hours stays silent`() {
        listener.onAccountSecurityChanged(securityChange(changeType = "PASSWORD_CHANGED", username = "zhangsan"))

        verify(securityAlertService, never()).recordAccountAnomaly(anyStr(), anyStr(), anyStrNN(), anyLongNN())
    }

    @Test
    fun `burst fires at third change within 24h and resets window`() {
        stubRecord()
        val base = OffsetDateTime.parse("2026-09-10T10:00:00+08:00")

        listener.onAccountSecurityChanged(securityChange(changeType = "PASSWORD_CHANGED", at = base))
        listener.onAccountSecurityChanged(
            securityChange(changeType = "PASSWORD_CHANGED", at = base.plusHours(2))
        )
        verify(securityAlertService, never()).recordAccountAnomaly(anyStr(), anyStr(), anyStrNN(), anyLongNN())

        listener.onAccountSecurityChanged(
            securityChange(changeType = "PASSWORD_CHANGED", at = base.plusHours(4))
        )
        verifySingleAlert("high")

        // 窗口已重置：后续 2 次变更重新计数，不再告警
        listener.onAccountSecurityChanged(
            securityChange(changeType = "PASSWORD_CHANGED", at = base.plusHours(6))
        )
        listener.onAccountSecurityChanged(
            securityChange(changeType = "PASSWORD_CHANGED", at = base.plusHours(8))
        )
        verify(securityAlertService, times(1)).recordAccountAnomaly(anyStr(), anyStr(), anyStrNN(), anyLongNN())
    }

    @Test
    fun `burst window ignores changes older than 24h`() {
        stubRecord()
        val base = OffsetDateTime.parse("2026-09-10T10:00:00+08:00")

        listener.onAccountSecurityChanged(securityChange(changeType = "PASSWORD_CHANGED", at = base))
        listener.onAccountSecurityChanged(
            securityChange(changeType = "PASSWORD_CHANGED", at = base.plusHours(23))
        )
        listener.onAccountSecurityChanged(
            securityChange(changeType = "PASSWORD_CHANGED", at = base.plusHours(25))
        )

        verifyNoInteractions(securityAlertService)
    }

    @Test
    fun `offhours password change alerts medium then cooldown suppresses`() {
        stubRecord()
        val night = OffsetDateTime.parse("2026-09-10T23:30:00+08:00")

        listener.onAccountSecurityChanged(securityChange(changeType = "PASSWORD_CHANGED", username = "zhangsan", at = night))
        verifySingleAlert("medium")

        listener.onAccountSecurityChanged(
            securityChange(changeType = "PASSWORD_CHANGED", username = "zhangsan", at = night.plusMinutes(30))
        )
        verify(securityAlertService, times(1)).recordAccountAnomaly(anyStr(), anyStr(), anyStrNN(), anyLongNN())
    }

    @Test
    fun `night mfa removal alerts only once via short circuit`() {
        stubRecord()
        val night = OffsetDateTime.parse("2026-09-10T23:30:00+08:00")

        listener.onAccountSecurityChanged(
            securityChange(changeType = "MFA_FACTOR_REMOVED", detail = "TOTP", at = night)
        )

        verifySingleAlert("high")
    }

    @Test
    fun `username resolves from membership then falls back to user id`() {
        stubRecord()
        `when`(membershipRepository.findMembershipsByIds(listOf(42L)))
            .thenReturn(listOf(MembershipEntity(id = 42L, uuid = "m-42", tenantId = 100L, username = "zhangsan")))

        listener.onAccountSecurityChanged(securityChange(changeType = "MFA_FACTOR_REMOVED", userId = 42L, detail = "TOTP"))

        val strCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(securityAlertService, times(1)).recordAccountAnomaly(
            strCaptor.capture(), strCaptor.capture(), eqS("high"), anyLongNN()
        )
        assertEquals("zhangsan", strCaptor.allValues[0])

        // 反查不到 → user:{id} 兜底
        `when`(membershipRepository.findMembershipsByIds(listOf(43L))).thenReturn(emptyList())
        listener.onAccountSecurityChanged(securityChange(changeType = "MFA_FACTOR_REMOVED", userId = 43L, detail = "passkey"))

        val fallbackCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(securityAlertService, times(2)).recordAccountAnomaly(
            fallbackCaptor.capture(), fallbackCaptor.capture(), eqS("high"), anyLongNN()
        )
        assertEquals("user:43", fallbackCaptor.allValues[2])
    }

    @Test
    fun `tenant flows through to alert`() {
        stubRecord()

        listener.onAccountSecurityChanged(
            securityChange(changeType = "MFA_FACTOR_REMOVED", detail = "SMS", tenantId = 100L)
        )

        val strCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(securityAlertService, times(1)).recordAccountAnomaly(
            strCaptor.capture(), strCaptor.capture(), eqS("high"), eqL(100L)
        )
    }

    @Test
    fun `password change without userId skips burst and offhours rules`() {
        listener.onAccountSecurityChanged(
            securityChange(changeType = "PASSWORD_CHANGED", userId = null, at = OffsetDateTime.parse("2026-09-10T23:30:00+08:00"))
        )

        verify(securityAlertService, never()).recordAccountAnomaly(anyStr(), anyStr(), anyStrNN(), anyLongNN())
    }
}
