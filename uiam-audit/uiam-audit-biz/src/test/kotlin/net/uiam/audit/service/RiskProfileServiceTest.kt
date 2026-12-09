package net.uiam.audit.service

import java.time.OffsetDateTime
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.audit.domain.entity.RiskLabelEntity
import net.uiam.audit.domain.entity.RiskProfileEntity
import net.uiam.audit.domain.enums.MemberRiskLabelEnum
import net.uiam.audit.repository.DepartureSignalRepository
import net.uiam.audit.repository.RiskLabelRepository
import net.uiam.audit.repository.RiskProfileRepository
import net.uiam.audit.service.impl.RiskProfileService
import net.uiam.audit.service.impl.RiskSignalEvaluator
import net.uiam.audit.service.impl.RuleRiskScorer
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import tools.jackson.databind.json.JsonMapper

/**
 * [RiskProfileService] 单测（Mockito，无 DB；employee-risk-profiling P16）。
 *
 * 时间锚一律基于 now()（过期判定/离职窗口依赖真实时钟，固定日期会随天漂移）。
 * captor 沿项目约定 `capture() ?: 实体()` 规避 Kotlin 非空内建检查。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@DisplayName("成员风险画像服务")
class RiskProfileServiceTest {

    private val profileRepository = mock(RiskProfileRepository::class.java)
    private val labelRepository = mock(RiskLabelRepository::class.java)
    private val departureSignalRepository = mock(DepartureSignalRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val loginAttemptQueryPort = mock(LoginAttemptQueryPort::class.java)

    private val jsonMapper = JsonMapper.builder().findAndAddModules().build()

    private val service = RiskProfileService(
        riskProfileRepository = profileRepository,
        riskLabelRepository = labelRepository,
        departureSignalRepository = departureSignalRepository,
        membershipRepository = membershipRepository,
        loginAttemptQueryPort = loginAttemptQueryPort,
        scorers = listOf(RuleRiskScorer())
    )

    /** Shadow 评分器桩：可控返回值/抛错，并记录调用次数与收到的输入 */
    private class ShadowScorer(
        private val result: RiskScore = RiskScore(99, "CRITICAL", emptyList(), false),
        private val error: Throwable? = null,
    ) : RiskScorer {
        override val id: String = "SHADOW"
        var calls: Int = 0
        var lastInput: RiskScoreInput? = null

        override fun score(input: RiskScoreInput): RiskScore {
            calls += 1
            lastInput = input
            error?.let { throw it }
            return result
        }
    }

    private fun now(): OffsetDateTime = OffsetDateTime.now().withNano(0)

    private fun membership(id: Long = 100L) = MembershipEntity(
        id = id, uuid = "m-uuid", tenantId = 1L, spaceId = 5L, username = "alice"
    )

    @Test
    fun `锁定事件入画：失败连击权重封顶并挂标签`() {
        `when`(membershipRepository.findMembershipByTenantAndUsername(1L, "alice")).thenReturn(membership())
        `when`(departureSignalRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)
        `when`(profileRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)

        service.applyLockoutEvent(tenantId = 1, identifier = "alice", failureCount = 10, occurredAt = now())

        val profileCaptor = ArgumentCaptor.forClass(RiskProfileEntity::class.java)
        verify(profileRepository).insert(profileCaptor.capture() ?: RiskProfileEntity())
        val profile = profileCaptor.value
        assertEquals(25, profile.currentScore) // 失败数 10 → 权重线性封顶 25
        assertEquals("LOW", profile.riskLevel) // 25 < 30
        assertEquals("alice", profile.username)
        assertTrue(profile.signals!!.contains(MemberRiskLabelEnum.MULTIPLE_FAILURES.code))

        val labelCaptor = ArgumentCaptor.forClass(RiskLabelEntity::class.java)
        verify(labelRepository).upsertActive(labelCaptor.capture() ?: RiskLabelEntity())
        assertEquals(MemberRiskLabelEnum.MULTIPLE_FAILURES.code, labelCaptor.value.labelCode)
    }

    @Test
    fun `登录成功事件：新IP命中挂标，未命中的行为标签自动摘除`() {
        `when`(membershipRepository.findMembershipById(100L)).thenReturn(membership())
        `when`(departureSignalRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)
        `when`(profileRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)
        // 历史基线：5 次同 IP 成功（早于本次事件）
        val history = (1..5).map {
            LoginAttemptSnapshot(
                success = true, ipAddress = "10.0.0.1",
                userAgent = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
                deviceFingerprint = null, attemptTime = now().minusDays(1)
            )
        }
        `when`(loginAttemptQueryPort.listRecentByUsername("alice", 1L, RiskProfileService.HISTORY_LIMIT))
            .thenReturn(history)
        `when`(
            loginAttemptQueryPort.countFailedSince(
                ArgumentMatchers.eq("alice") ?: "alice",
                ArgumentMatchers.eq(1L),
                ArgumentMatchers.any(OffsetDateTime::class.java) ?: now()
            )
        ).thenReturn(0L)

        service.applyLoginEvent(
            tenantId = 1, membershipId = 100,
            clientIp = "2.2.2.2", userAgent = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
            occurredAt = now().withHour(14)
        )

        val profileCaptor = ArgumentCaptor.forClass(RiskProfileEntity::class.java)
        verify(profileRepository).insert(profileCaptor.capture() ?: RiskProfileEntity())
        assertEquals(20, profileCaptor.value.currentScore) // 仅 NEW_IP

        val labelCaptor = ArgumentCaptor.forClass(RiskLabelEntity::class.java)
        verify(labelRepository).upsertActive(labelCaptor.capture() ?: RiskLabelEntity())
        assertEquals(MemberRiskLabelEnum.NEW_IP.code, labelCaptor.value.labelCode)
        // 其余三个行为标签未命中 → 摘除
        for (code in setOf(
            RiskSignalEvaluator.SIGNAL_UNFAMILIAR_DEVICE,
            RiskSignalEvaluator.SIGNAL_OFF_HOURS_ACCESS,
            RiskSignalEvaluator.SIGNAL_MULTIPLE_FAILURES
        )) {
            verify(labelRepository).deactivate(1L, 100L, code)
        }
    }

    @Test
    fun `shadow 评分器被调用但不改变权威入画`() {
        `when`(membershipRepository.findMembershipById(100L)).thenReturn(membership())
        `when`(departureSignalRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)
        `when`(profileRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)
        val history = (1..5).map {
            LoginAttemptSnapshot(
                success = true, ipAddress = "10.0.0.1",
                userAgent = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
                deviceFingerprint = null, attemptTime = now().minusDays(1)
            )
        }
        `when`(loginAttemptQueryPort.listRecentByUsername("alice", 1L, RiskProfileService.HISTORY_LIMIT))
            .thenReturn(history)
        `when`(
            loginAttemptQueryPort.countFailedSince(
                ArgumentMatchers.eq("alice") ?: "alice",
                ArgumentMatchers.eq(1L),
                ArgumentMatchers.any(OffsetDateTime::class.java) ?: now()
            )
        ).thenReturn(0L)
        val shadow = ShadowScorer()
        val shadowed = RiskProfileService(
            riskProfileRepository = profileRepository,
            riskLabelRepository = labelRepository,
            departureSignalRepository = departureSignalRepository,
            membershipRepository = membershipRepository,
            loginAttemptQueryPort = loginAttemptQueryPort,
            scorers = listOf(RuleRiskScorer(), shadow)
        )

        shadowed.applyLoginEvent(
            tenantId = 1, membershipId = 100,
            clientIp = "2.2.2.2", userAgent = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
            occurredAt = now().withHour(14)
        )

        // shadow 收到与权威评分器相同的输入，其 99/CRITICAL 结果不落画像
        assertEquals(1, shadow.calls)
        assertEquals("2.2.2.2", shadow.lastInput?.clientIp)
        val profileCaptor = ArgumentCaptor.forClass(RiskProfileEntity::class.java)
        verify(profileRepository).insert(profileCaptor.capture() ?: RiskProfileEntity())
        assertEquals(20, profileCaptor.value.currentScore)
        assertEquals("LOW", profileCaptor.value.riskLevel)
    }

    @Test
    fun `shadow 评分器抛错不影响权威入画`() {
        `when`(membershipRepository.findMembershipById(100L)).thenReturn(membership())
        `when`(departureSignalRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)
        `when`(profileRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)
        val history = (1..5).map {
            LoginAttemptSnapshot(
                success = true, ipAddress = "10.0.0.1",
                userAgent = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
                deviceFingerprint = null, attemptTime = now().minusDays(1)
            )
        }
        `when`(loginAttemptQueryPort.listRecentByUsername("alice", 1L, RiskProfileService.HISTORY_LIMIT))
            .thenReturn(history)
        `when`(
            loginAttemptQueryPort.countFailedSince(
                ArgumentMatchers.eq("alice") ?: "alice",
                ArgumentMatchers.eq(1L),
                ArgumentMatchers.any(OffsetDateTime::class.java) ?: now()
            )
        ).thenReturn(0L)
        val shadow = ShadowScorer(error = IllegalStateException("model gateway down"))
        val shadowed = RiskProfileService(
            riskProfileRepository = profileRepository,
            riskLabelRepository = labelRepository,
            departureSignalRepository = departureSignalRepository,
            membershipRepository = membershipRepository,
            loginAttemptQueryPort = loginAttemptQueryPort,
            scorers = listOf(RuleRiskScorer(), shadow)
        )

        shadowed.applyLoginEvent(
            tenantId = 1, membershipId = 100,
            clientIp = "2.2.2.2", userAgent = "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
            occurredAt = now().withHour(14)
        )

        assertEquals(1, shadow.calls)
        val profileCaptor = ArgumentCaptor.forClass(RiskProfileEntity::class.java)
        verify(profileRepository).insert(profileCaptor.capture() ?: RiskProfileEntity())
        assertEquals(20, profileCaptor.value.currentScore)
    }

    @Test
    fun `无画像且无权限信号时 merge 不建行`() {
        `when`(profileRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)

        service.mergePermissionSignals(1L, 5L, 100L, "alice", emptyList())

        verify(profileRepository, never()).insert(ArgumentMatchers.any(RiskProfileEntity::class.java) ?: RiskProfileEntity())
        verify(profileRepository, never()).update(ArgumentMatchers.any(RiskProfileEntity::class.java) ?: RiskProfileEntity())
    }

    @Test
    fun `merge 权限信号保留行为信号并重算分数`() {
        val behavioral = RiskProfileService.StoredSignal(
            code = RiskSignalEvaluator.SIGNAL_NEW_IP, weight = 20,
            detail = "new ip", raisedAt = now().minusHours(1), expiresAt = now().plusHours(23)
        )
        val existing = RiskProfileEntity(
            id = 9L, uuid = "p-uuid", tenantId = 1L, spaceId = 5L, membershipId = 100L,
            username = "alice", signals = jsonMapper.writeValueAsString(listOf(behavioral))
        )
        `when`(profileRepository.findByTenantAndMembership(1L, 100L)).thenReturn(existing)
        `when`(departureSignalRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)

        service.mergePermissionSignals(
            1L, 5L, 100L, "alice",
            listOf(
                RiskProfileService.PermissionSignal(MemberRiskLabelEnum.TOXIC_PERMISSIONS.code, 40, "组合命中")
            )
        )

        val captor = ArgumentCaptor.forClass(RiskProfileEntity::class.java)
        verify(profileRepository).update(captor.capture() ?: RiskProfileEntity())
        assertEquals(60, captor.value.currentScore) // 行为 20 + 权限 40
        assertEquals("HIGH", captor.value.riskLevel)
        val signals = jsonMapper.readValue(captor.value.signals, Array<RiskProfileService.StoredSignal>::class.java)
        assertEquals(2, signals.size)
    }

    @Test
    fun `effectiveView 过滤过期行为信号并重算展示分`() {
        val expired = RiskProfileService.StoredSignal(
            code = RiskSignalEvaluator.SIGNAL_NEW_IP, weight = 20,
            raisedAt = now().minusHours(30), expiresAt = now().minusHours(6)
        )
        val toxic = RiskProfileService.StoredSignal(
            code = MemberRiskLabelEnum.TOXIC_PERMISSIONS.code, weight = 40,
            raisedAt = now().minusHours(1), expiresAt = null
        )
        val profile = RiskProfileEntity(
            id = 9L, uuid = "p-uuid", tenantId = 1L, spaceId = 5L, membershipId = 100L,
            username = "alice", currentScore = 99, riskLevel = "CRITICAL",
            signals = jsonMapper.writeValueAsString(listOf(expired, toxic))
        )
        `when`(departureSignalRepository.findByTenantAndMembership(1L, 100L)).thenReturn(null)

        val view = service.effectiveView(profile)

        assertEquals(40, view.score) // 过期行为信号不计
        assertEquals("MEDIUM", view.level)
        assertFalse(view.departing)
    }
}
