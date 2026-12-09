package net.uiam.authn.security

import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authn.domain.event.IpBlacklistHitEvent
import net.uiam.core.domain.entity.IpRuleEntity
import net.uiam.core.repository.IpRuleRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * IP 黑名单守卫单测（纯 Mockito）。
 *
 * 覆盖：空 IP 放行、无规则放行、黑名单拒绝+事件、白名单优先、过期跳过、
 * 脏规则跳过、规则加载失败放行（可用性优先）。
 */
class IpBlacklistGuardTest {

    private val ipRuleRepository: IpRuleRepository = mock(IpRuleRepository::class.java)
    private val eventPublisher: ApplicationEventPublisher = mock(ApplicationEventPublisher::class.java)
    private val guard = IpBlacklistGuard(ipRuleRepository, eventPublisher)

    private fun rule(
        ruleType: String,
        ipOrCidr: String,
        expireAt: OffsetDateTime? = null,
        name: String? = null
    ) = IpRuleEntity(ruleType = ruleType, ipOrCidr = ipOrCidr, expireAt = expireAt, name = name)

    // Mockito 5 any()/eq()/captor.capture() 对引用类型返回 null —— 非空参数位置 elvis 占位（既定裁定）
    private fun anyEvent(): Any = org.mockito.Mockito.any() ?: Any()

    private fun stubRules(rules: List<IpRuleEntity>) {
        `when`(ipRuleRepository.listActiveRules(org.mockito.ArgumentMatchers.eq(100L) ?: 100L, org.mockito.ArgumentMatchers.eq(0L), org.mockito.ArgumentMatchers.isNull()))
            .thenReturn(rules)
    }

    @Test
    fun `blank client ip passes without loading rules`() {
        assertDoesNotThrow { guard.ensureAllowed("", "UA", 100L, "alice") }
        verify(ipRuleRepository, never()).listActiveRules(100L, 0L, null)
    }

    @Test
    fun `no rules passes`() {
        stubRules(emptyList())

        assertDoesNotThrow { guard.ensureAllowed("1.2.3.4", "UA", 100L, "alice") }
        verify(eventPublisher, never()).publishEvent(anyEvent())
    }

    @Test
    fun `blacklist hit blocks and publishes event with tenant passthrough`() {
        stubRules(listOf(rule("blacklist", "1.2.3.0/24", name = "办公区黑名单")))

        val ex = assertThrows(ProblemException::class.java) {
            guard.ensureAllowed("1.2.3.66", "UA", 100L, "alice")
        }

        assertTrue(ex.message!!.contains("禁止") || ex.message!!.contains("黑名单") || ex.message!!.contains("IP"))
        val captor = ArgumentCaptor.forClass(IpBlacklistHitEvent::class.java)
        verify(eventPublisher).publishEvent(captor.capture() ?: Any())
        val event = captor.value
        assertEquals("1.2.3.0/24", event.matchedRule)
        assertEquals("办公区黑名单", event.ruleName)
        assertEquals(100L, event.tenantId)
        assertEquals("alice", event.identifier)
    }

    @Test
    fun `whitelist match overrides blacklist`() {
        stubRules(
            listOf(
                rule("blacklist", "1.2.3.0/24"),
                rule("whitelist", "1.2.3.66")
            )
        )

        assertDoesNotThrow { guard.ensureAllowed("1.2.3.66", "UA", 100L, "alice") }
        verify(eventPublisher, never()).publishEvent(anyEvent())
    }

    @Test
    fun `expired blacklist rule skipped`() {
        stubRules(
            listOf(
                rule("blacklist", "1.2.3.0/24", expireAt = OffsetDateTime.now().minusHours(1)),
                rule("blacklist", "9.9.9.9", expireAt = OffsetDateTime.now().plusHours(1))
            )
        )

        // 1.2.3.4 只命中已过期规则 → 放行
        assertDoesNotThrow { guard.ensureAllowed("1.2.3.4", "UA", 100L, "alice") }
        // 9.9.9.9 命中未过期规则 → 拒绝
        assertThrows(ProblemException::class.java) {
            guard.ensureAllowed("9.9.9.9", "UA", 100L, "alice")
        }
    }

    @Test
    fun `malformed rule skipped without blocking`() {
        stubRules(listOf(rule("blacklist", "not-an-ip")))

        assertDoesNotThrow { guard.ensureAllowed("1.2.3.4", "UA", 100L, "alice") }
    }

    @Test
    fun `rule loading failure fails open`() {
        `when`(
            ipRuleRepository.listActiveRules(
                org.mockito.ArgumentMatchers.eq(100L) ?: 100L,
                org.mockito.ArgumentMatchers.eq(0L),
                org.mockito.ArgumentMatchers.isNull()
            )
        ).thenThrow(RuntimeException("db down"))

        assertDoesNotThrow { guard.ensureAllowed("1.2.3.4", "UA", 100L, "alice") }
    }

    @Test
    fun `no tenant context checks global rules only`() {
        `when`(
            ipRuleRepository.listActiveRules(
                org.mockito.ArgumentMatchers.eq(0L) ?: 0L,
                org.mockito.ArgumentMatchers.eq(0L),
                org.mockito.ArgumentMatchers.isNull()
            )
        ).thenReturn(listOf(rule("blacklist", "1.2.3.4")))

        assertThrows(ProblemException::class.java) {
            guard.ensureAllowed("1.2.3.4", "UA", null, "alice")
        }
    }
}
