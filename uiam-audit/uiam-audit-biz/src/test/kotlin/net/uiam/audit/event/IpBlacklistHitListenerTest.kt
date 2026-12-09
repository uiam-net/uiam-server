package net.uiam.audit.event

import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyString
import org.mockito.ArgumentMatchers.eq
import org.mockito.ArgumentMatchers.isNull
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import net.uiam.authn.domain.event.IpBlacklistHitEvent
import net.uiam.audit.service.impl.SecurityAlertServiceImpl
import java.time.OffsetDateTime

/**
 * IP 黑名单命中告警监听器单测（纯 Mockito）：透传 + 吞异常。
 */
class IpBlacklistHitListenerTest {

    private val alertService: SecurityAlertServiceImpl = mock(SecurityAlertServiceImpl::class.java)
    private val listener = IpBlacklistHitListener(alertService)

    private val event = IpBlacklistHitEvent(
        identifier = "alice",
        tenantId = 42L,
        clientIp = "1.2.3.4",
        userAgent = "Mozilla/5.0",
        matchedRule = "1.2.3.0/24",
        ruleName = "办公区黑名单",
        occurredAt = OffsetDateTime.now()
    )

    @Test
    fun `hit event recorded as ip blacklist alert with tenant passthrough`() {
        listener.onIpBlacklistHit(event)

        verify(alertService).recordIpBlacklistHit(
            eq("1.2.3.4") ?: "1.2.3.4", eq("Mozilla/5.0"), eq("alice"),
            anyString(), eq(42L)
        )
    }

    @Test
    fun `global hit falls back to sentinel tenant`() {
        listener.onIpBlacklistHit(event.copy(tenantId = null, identifier = null, userAgent = null))

        verify(alertService).recordIpBlacklistHit(
            eq("1.2.3.4") ?: "1.2.3.4", isNull(), isNull(),
            anyString(), isNull()
        )
    }

    @Test
    fun `alert write failure must not propagate`() {
        `when`(
            alertService.recordIpBlacklistHit(any(), any(), any(), anyString(), any())
        ).thenThrow(RuntimeException("db down"))

        assertDoesNotThrow { listener.onIpBlacklistHit(event) }
    }

    @Test
    fun `detail carries rule name and text`() {
        listener.onIpBlacklistHit(event)

        val captor = org.mockito.ArgumentCaptor.forClass(String::class.java)
        verify(alertService).recordIpBlacklistHit(
            any(), any(), any(),
            captor.capture() ?: "x", any()
        )
        assertEquals(true, captor.value.contains("办公区黑名单"))
    }
}
