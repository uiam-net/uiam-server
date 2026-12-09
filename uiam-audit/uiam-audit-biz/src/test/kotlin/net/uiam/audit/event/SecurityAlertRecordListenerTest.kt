package net.uiam.audit.event

import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.ArgumentMatchers.isNull
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import net.uiam.authn.domain.event.AccountLockoutEvent
import net.uiam.audit.service.impl.SecurityAlertServiceImpl
import java.time.OffsetDateTime

/**
 * 账户锁定告警监听器单测（纯 Mockito）。
 *
 * 覆盖：事件→brute_force 告警字段透传（含租户归属）、跨租户路径落全局哨兵（tenantId=null）、
 * 告警写入失败不外溢（登录主流程不受影响）。
 */
class SecurityAlertRecordListenerTest {

    private val alertService: SecurityAlertServiceImpl = mock(SecurityAlertServiceImpl::class.java)
    private val listener = SecurityAlertRecordListener(alertService)

    private val event = AccountLockoutEvent(
        identifier = "alice",
        tenantId = 42L,
        clientIp = "1.2.3.4",
        userAgent = "Mozilla/5.0",
        failureCount = 5,
        failureReason = "密码不匹配",
        occurredAt = OffsetDateTime.now()
    )

    @Test
    fun `lockout event recorded as brute force alert with tenant passthrough`() {
        listener.onAccountLockout(event)

        // Mockito 5 eq() 对引用类型返回 null —— 非空参数位置用 elvis 占位（同 MembershipAttributeValuesServiceImplTest 裁定）
        verify(alertService).recordBruteForce(
            eq("alice") ?: "alice", eq("1.2.3.4"), eq("Mozilla/5.0"),
            eq("连续失败 5 次触发账户锁定（原因：密码不匹配）"),
            eq("high") ?: "high", eq(42L)
        )
    }

    @Test
    fun `cross-tenant lockout falls back to global sentinel`() {
        listener.onAccountLockout(event.copy(tenantId = null, clientIp = null, userAgent = null))

        verify(alertService).recordBruteForce(
            eq("alice") ?: "alice", isNull(), isNull(),
            anyString(), eq("high") ?: "high", isNull()
        )
    }

    @Test
    fun `alert write failure must not propagate`() {
        `when`(
            alertService.recordBruteForce(anyString(), any(), any(), any(), anyString(), any())
        ).thenThrow(RuntimeException("db down"))

        assertDoesNotThrow { listener.onAccountLockout(event) }
    }
}
