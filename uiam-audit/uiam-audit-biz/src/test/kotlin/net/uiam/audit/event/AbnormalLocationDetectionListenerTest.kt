package net.uiam.audit.event

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import net.uiam.authn.domain.event.LoginSucceededEvent
import net.uiam.authn.domain.resp.LoginAttemptSummary
import net.uiam.authn.security.LoginLocationResolver
import net.uiam.audit.service.impl.SecurityAlertServiceImpl
import net.uiam.authn.service.ILoginAttemptService
import java.time.OffsetDateTime

/**
 * 登录位置异常检测监听器单测（纯 Mockito）。
 *
 * 覆盖：新 IP 首次登录告警（含租户覆盖）、已知 IP 不告警、无成功基线不告警、
 * 跨租户基线隔离、开关关闭、位置级异地对比。
 */
class AbnormalLocationDetectionListenerTest {

    private val securityAlertService: SecurityAlertServiceImpl = mock(SecurityAlertServiceImpl::class.java)
    private val loginAttemptService: ILoginAttemptService = mock(ILoginAttemptService::class.java)
    private val locationResolver: LoginLocationResolver = mock(LoginLocationResolver::class.java)

    private val listener = AbnormalLocationDetectionListener(
        securityAlertService = securityAlertService,
        loginAttemptService = loginAttemptService,
        loginLocationResolver = locationResolver,
        enabled = true
    )

    private val occurredAt = OffsetDateTime.parse("2026-09-10T10:00:00+08:00")

    // Mockito 5 eq()/capture() 对引用类型返回 null —— 非空参数位置 elvis 占位
    private fun eqL(v: Long): Long = ArgumentMatchers.eq(v) ?: v

    private fun successAttempt(ip: String?, at: OffsetDateTime, tenantId: Long? = 100L) = LoginAttemptSummary(
        attemptTime = at,
        ipAddress = ip,
        userAgent = "UA",
        success = true,
        failureReason = null,
        tenantId = tenantId
    )

    private fun event(ip: String?) = LoginSucceededEvent(
        identifier = "zhangsan",
        username = "zhangsan",
        tenantId = 100L,
        identityId = 5L,
        clientIp = ip,
        userAgent = "Mozilla/5.0",
        occurredAt = occurredAt
    )

    private fun stubBaseline(vararg attempts: LoginAttemptSummary) {
        `when`(loginAttemptService.listRecentByUsername(ArgumentMatchers.eq("zhangsan") ?: "zhangsan", ArgumentMatchers.anyInt()))
            .thenReturn(attempts.toList())
    }

    @Test
    fun `first seen ip raises abnormal location alert with tenant override`() {
        stubBaseline(
            successAttempt("1.1.1.1", occurredAt.minusDays(1)),
            successAttempt("1.1.1.1", occurredAt.minusDays(2))
        )
        `when`(locationResolver.resolveLocation(ArgumentMatchers.any() ?: "x")).thenReturn(null)

        listener.onLoginSucceeded(event("2.2.2.2"))

        val captor = ArgumentCaptor.forClass(String::class.java)
        verify(securityAlertService).recordAbnormalLocation(
            identityId = eqL(5L),
            username = ArgumentMatchers.eq("zhangsan") ?: "zhangsan",
            clientIp = ArgumentMatchers.eq("2.2.2.2") ?: "2.2.2.2",
            location = ArgumentMatchers.isNull(),
            userAgent = ArgumentMatchers.any() ?: "UA",
            detail = captor.capture() ?: "",
            tenantId = eqL(100L)
        )
        assertTrue((captor.value ?: "").contains("新 IP 首次登录"))
        assertTrue((captor.value ?: "").contains("2.2.2.2"))
    }

    @Test
    fun `known ip does not alert`() {
        stubBaseline(successAttempt("1.1.1.1", occurredAt.minusDays(1)))

        listener.onLoginSucceeded(event("1.1.1.1"))

        verify(securityAlertService, never()).recordAbnormalLocation(
            ArgumentMatchers.anyLong(), ArgumentMatchers.any(), ArgumentMatchers.any(),
            ArgumentMatchers.any(), ArgumentMatchers.any(), ArgumentMatchers.any(), ArgumentMatchers.any()
        )
    }

    @Test
    fun `no success baseline does not alert`() {
        stubBaseline(
            LoginAttemptSummary(
                attemptTime = occurredAt.minusDays(1),
                ipAddress = "1.1.1.1",
                userAgent = "UA",
                success = false,
                failureReason = "密码不匹配",
                tenantId = 100L
            )
        )

        listener.onLoginSucceeded(event("2.2.2.2"))

        verify(securityAlertService, never()).recordAbnormalLocation(
            ArgumentMatchers.anyLong(), ArgumentMatchers.any(), ArgumentMatchers.any(),
            ArgumentMatchers.any(), ArgumentMatchers.any(), ArgumentMatchers.any(), ArgumentMatchers.any()
        )
    }

    @Test
    fun `baseline from other tenant is excluded`() {
        stubBaseline(successAttempt("1.1.1.1", occurredAt.minusDays(1), tenantId = 999L))

        listener.onLoginSucceeded(event("2.2.2.2"))

        verify(securityAlertService, never()).recordAbnormalLocation(
            ArgumentMatchers.anyLong(), ArgumentMatchers.any(), ArgumentMatchers.any(),
            ArgumentMatchers.any(), ArgumentMatchers.any(), ArgumentMatchers.any(), ArgumentMatchers.any()
        )
    }

    @Test
    fun `disabled flag skips detection entirely`() {
        val disabled = AbnormalLocationDetectionListener(
            securityAlertService = securityAlertService,
            loginAttemptService = loginAttemptService,
            loginLocationResolver = locationResolver,
            enabled = false
        )

        disabled.onLoginSucceeded(event("2.2.2.2"))

        verifyNoInteractions()
    }

    @Test
    fun `location mismatch appends travel suspicion detail`() {
        stubBaseline(successAttempt("1.1.1.1", occurredAt.minusDays(1)))
        `when`(locationResolver.resolveLocation(ArgumentMatchers.eq("2.2.2.2") ?: "2.2.2.2")).thenReturn("广东省深圳市")
        `when`(locationResolver.resolveLocation(ArgumentMatchers.eq("1.1.1.1") ?: "1.1.1.1")).thenReturn("浙江省杭州市")

        listener.onLoginSucceeded(event("2.2.2.2"))

        val captor = ArgumentCaptor.forClass(String::class.java)
        verify(securityAlertService).recordAbnormalLocation(
            identityId = eqL(5L),
            username = ArgumentMatchers.eq("zhangsan") ?: "zhangsan",
            clientIp = ArgumentMatchers.eq("2.2.2.2") ?: "2.2.2.2",
            location = ArgumentMatchers.eq("广东省深圳市") ?: "广东省深圳市",
            userAgent = ArgumentMatchers.any() ?: "UA",
            detail = captor.capture() ?: "",
            tenantId = eqL(100L)
        )
        assertTrue((captor.value ?: "").contains("异地登录嫌疑"))
    }

    private fun verifyNoInteractions() {
        Mockito.verifyNoInteractions(securityAlertService)
    }
}
