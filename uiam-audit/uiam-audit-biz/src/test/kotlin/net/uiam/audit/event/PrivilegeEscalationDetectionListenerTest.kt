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
import net.uiam.authz.domain.event.PrivilegeChangedEvent
import java.time.OffsetDateTime

/**
 * 特权变更异常检测监听器单测（纯 Mockito，privilege-anomaly P15）。
 *
 * 覆盖：开关门禁、自授权、高频授权滑窗与重置、深夜授权与冷却、
 * REVOKE 不告警、短路（每事件至多一条告警）、租户与用户名传递。
 */
class PrivilegeEscalationDetectionListenerTest {

    private val securityAlertService: SecurityAlertServiceImpl = mock(SecurityAlertServiceImpl::class.java)

    private val listener = PrivilegeEscalationDetectionListener(
        securityAlertService = securityAlertService,
        enabled = true
    )

    // Mockito 5 any()/anyLong() 对引用类型返回 null/装箱 —— 非空参数 elvis 占位（同 SecurityDigestServiceTest）
    private fun anyStr(): String? = org.mockito.Mockito.any()
    private fun anyStrNN(): String = org.mockito.Mockito.any() ?: ""
    private fun anyLongNN(): Long = org.mockito.ArgumentMatchers.anyLong() ?: 0L
    private fun anyEntity(): SecurityAlertEntity = org.mockito.Mockito.any() ?: SecurityAlertEntity()
    private fun eqL(v: Long): Long = org.mockito.ArgumentMatchers.eq(v) ?: v

    private fun stubRecord() {
        `when`(securityAlertService.recordPrivilegeEscalation(anyStr(), anyStr(), anyStrNN(), anyLongNN()))
            .thenReturn(SecurityAlertEntity(id = 1L, uuid = "alert", alertType = "privilege_escalation"))
    }

    private fun grant(
        changeType: String = "GRANT_ROLE",
        operatorId: Long? = 7L,
        targetType: String = "USER",
        targetId: Long = 42L,
        targetUsername: String? = "zhangsan",
        roleId: Long? = 55L,
        roleCode: String? = "admin",
        tenantId: Long? = 100L,
        at: OffsetDateTime = OffsetDateTime.parse("2026-09-10T10:00:00+08:00")
    ): PrivilegeChangedEvent = PrivilegeChangedEvent(
        changeType = changeType,
        operatorId = operatorId,
        operatorUsername = "operator",
        targetType = targetType,
        targetId = targetId,
        targetUsername = targetUsername,
        roleId = roleId,
        roleCode = roleCode,
        permissionCount = 1,
        tenantId = tenantId,
        occurredAt = at
    )

    private fun eqS(v: String): String = org.mockito.ArgumentMatchers.eq(v) ?: v

    private fun verifySingleAlert(severity: String) {
        verify(securityAlertService, times(1)).recordPrivilegeEscalation(anyStr(), anyStr(), eqS(severity), anyLongNN())
    }

    @Test
    fun `disabled switch never alerts`() {
        val muted = PrivilegeEscalationDetectionListener(securityAlertService, enabled = false)
        assertNotNull(muted)

        muted.onPrivilegeChanged(grant(operatorId = 42L, targetId = 42L))

        verifyNoInteractions(securityAlertService)
    }

    @Test
    fun `self grant alerts high severity`() {
        stubRecord()

        listener.onPrivilegeChanged(grant(operatorId = 42L, targetId = 42L))

        verifySingleAlert("high")
    }

    @Test
    fun `revoke events never alert`() {
        listener.onPrivilegeChanged(grant(changeType = "REVOKE_ROLE", operatorId = 42L, targetId = 42L))
        listener.onPrivilegeChanged(grant(changeType = "REVOKE_PERMISSION", targetType = "ROLE"))

        verifyNoInteractions(securityAlertService)
    }

    @Test
    fun `operator without identity skips burst and offhours rules`() {
        // 非自授权 + 无 operatorId => 只剩滑窗/深夜规则，均跳过
        listener.onPrivilegeChanged(grant(operatorId = null, at = OffsetDateTime.parse("2026-09-10T23:30:00+08:00")))

        verify(securityAlertService, never()).recordPrivilegeEscalation(anyStr(), anyStr(), anyStrNN(), anyLongNN())
    }

    @Test
    fun `burst fires at threshold and resets window`() {
        stubRecord()
        val base = OffsetDateTime.parse("2026-09-10T10:00:00+08:00")

        // 前 4 次不告警
        repeat(4) { i ->
            listener.onPrivilegeChanged(grant(operatorId = 7L, targetId = 100L + i, at = base.plusMinutes(i.toLong())))
        }
        verify(securityAlertService, never()).recordPrivilegeEscalation(anyStr(), anyStr(), anyStrNN(), anyLongNN())

        // 第 5 次（10 分钟窗内）触发
        listener.onPrivilegeChanged(grant(operatorId = 7L, targetId = 200L, at = base.plusMinutes(9)))
        verifySingleAlert("high")

        // 窗口已重置：重置后同操作者再累计 4 次（不足阈值）不再告警
        repeat(4) { i ->
            listener.onPrivilegeChanged(grant(operatorId = 7L, targetId = 300L + i, at = base.plusMinutes(10L + i)))
        }
        verify(securityAlertService, times(1)).recordPrivilegeEscalation(anyStr(), anyStr(), anyStrNN(), anyLongNN())
    }

    @Test
    fun `different operators do not share burst window`() {
        stubRecord()
        val base = OffsetDateTime.parse("2026-09-10T10:00:00+08:00")

        repeat(4) { i ->
            listener.onPrivilegeChanged(grant(operatorId = 7L, targetId = 100L + i, at = base.plusMinutes(i.toLong())))
            listener.onPrivilegeChanged(grant(operatorId = 8L, targetId = 100L + i, at = base.plusMinutes(i.toLong())))
        }

        verifyNoInteractions(securityAlertService)
    }

    @Test
    fun `offhours grant alerts medium then cooldown suppresses`() {
        stubRecord()
        val night = OffsetDateTime.parse("2026-09-10T23:30:00+08:00")

        listener.onPrivilegeChanged(grant(operatorId = 7L, targetId = 42L, at = night))
        verifySingleAlert("medium")

        // 冷却内第二条深夜授权不告警
        listener.onPrivilegeChanged(
            grant(operatorId = 7L, targetId = 43L, at = night.plusMinutes(30))
        )
        verify(securityAlertService, times(1)).recordPrivilegeEscalation(anyStr(), anyStr(), anyStrNN(), anyLongNN())
    }

    @Test
    fun `night self grant alerts only once via short circuit`() {
        stubRecord()
        val night = OffsetDateTime.parse("2026-09-10T23:30:00+08:00")

        listener.onPrivilegeChanged(grant(operatorId = 42L, targetId = 42L, at = night))

        verifySingleAlert("high")
    }

    @Test
    fun `tenant and username flow through to alert`() {
        stubRecord()

        listener.onPrivilegeChanged(
            grant(operatorId = 42L, targetId = 42L, targetUsername = "zhangsan", tenantId = 100L)
        )

        val strCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(securityAlertService, times(1)).recordPrivilegeEscalation(
            strCaptor.capture(), strCaptor.capture(), anyStrNN(), eqL(100L)
        )
        assertEquals("zhangsan", strCaptor.allValues[0])
    }
}
