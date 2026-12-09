package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.Mockito.verify
import org.mockito.kotlin.any
import org.mockito.kotlin.eq
import net.uiam.authn.domain.entity.RegistrationTokenEntity
import net.uiam.authn.domain.req.RegistrationTokenIssueReq
import net.uiam.authn.repository.RegistrationTokenRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * RFC 7591 初始访问令牌服务单测（S091）：
 *
 * - issue 生成 `rt-` 前缀不透明令牌，落库只存 SHA-256 哈希，默认 TTL/限额可覆盖；
 * - consumeForRegistration：前缀/存在性/过期/超限/吊销/并发守卫逐层拒绝，
 *   成功时返回租户归属与 scope 白名单（JSON 列解析）。
 */
class RegistrationTokenServiceImplTest {

    private val repository = mock(RegistrationTokenRepository::class.java)

    private val service = RegistrationTokenServiceImpl(
        repository,
        defaultTtlHours = 24,
        defaultMaxUses = 10
    )

    /** mockito 5 + Kotlin 下 ArgumentCaptor.capture() 有 null 检查限制，用 thenAnswer 捕获落库实体 */
    private val inserted = mutableListOf<RegistrationTokenEntity>()

    private fun entity(
        tenantId: Long = 42L,
        uuid: String = "0197aaaa-bbbb-7ccc-dddd-eeeeffff0000",
        allowedScopes: String? = null,
        status: Int = 1,
        maxUses: Int = 10,
        useCount: Int = 0,
        expiresAt: OffsetDateTime = OffsetDateTime.now(ZoneOffset.UTC).plusHours(1)
    ) = RegistrationTokenEntity(
        id = 1L,
        uuid = uuid,
        tenantId = tenantId,
        name = "示例应用接入",
        tokenHash = "a".repeat(64),
        allowedScopes = allowedScopes,
        status = status,
        maxUses = maxUses,
        useCount = useCount,
        expiresAt = expiresAt
    )

    // ---------- issue ----------

    @Test
    fun `issue 返回 rt- 前缀一次性令牌并按默认 TTL 与限额落库`() {
        `when`(repository.insert(any())).thenAnswer { inv -> inserted.add(inv.getArgument(0) as RegistrationTokenEntity); 1 }
        val resp = service.issue("42", RegistrationTokenIssueReq(name = "示例应用接入"))

        assertTrue(resp.token.startsWith("rt-"), "令牌应有 rt- 前缀")
        assertTrue(resp.token.length > 40, "令牌应有足够熵（32 字节 base64url）")
        assertEquals(10, resp.maxUses)
        assertEquals(1, inserted.size)
        val saved = inserted.single()
        assertEquals(42L, saved.tenantId)
        assertEquals(RegistrationTokenServiceImpl.sha256Hex(resp.token), saved.tokenHash)
        assertNotEquals(resp.token, saved.tokenHash, "落库绝不能是明文")
    }

    @Test
    fun `issue 自定义 ttl 限额与 scope 白名单生效`() {
        `when`(repository.insert(any())).thenAnswer { inv -> inserted.add(inv.getArgument(0) as RegistrationTokenEntity); 1 }
        val resp = service.issue(
            "42",
            RegistrationTokenIssueReq(name = "n", maxUses = 1, ttlHours = 48, allowedScopes = listOf("crm.read", "crm.write"))
        )

        assertEquals(1, resp.maxUses)
        assertEquals(1, inserted.size)
        val saved = inserted.single()
        val hours = java.time.Duration.between(
            OffsetDateTime.now(ZoneOffset.UTC),
            saved.expiresAt
        ).toHours()
        assertTrue(hours in 47..49, "48h TTL 实际 ${hours}h")
        assertTrue(saved.allowedScopes.orEmpty().contains("crm.read"))
    }

    // ---------- consumeForRegistration ----------

    @Test
    fun `非 rt- 前缀直接拒绝（不查库）`() {
        assertThrows<ProblemException> { service.peekForRegistration("sk-not-a-registration-token") }
    }

    @Test
    fun `过期令牌拒绝`() {
        val expired = entity(expiresAt = OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1))
        `when`(repository.findByTokenHash(RegistrationTokenServiceImpl.sha256Hex("rt-valid"))).thenReturn(expired)

        assertThrows<ProblemException> { service.peekForRegistration("rt-valid") }
    }

    @Test
    fun `已吊销令牌拒绝`() {
        val revoked = entity(status = 0)
        `when`(repository.findByTokenHash(RegistrationTokenServiceImpl.sha256Hex("rt-valid"))).thenReturn(revoked)

        assertThrows<ProblemException> { service.peekForRegistration("rt-valid") }
    }

    @Test
    fun `超限令牌拒绝`() {
        val exhausted = entity(maxUses = 10, useCount = 10)
        `when`(repository.findByTokenHash(RegistrationTokenServiceImpl.sha256Hex("rt-valid"))).thenReturn(exhausted)

        assertThrows<ProblemException> { service.peekForRegistration("rt-valid") }
    }

    @Test
    fun `未知令牌拒绝`() {
        `when`(repository.findByTokenHash(RegistrationTokenServiceImpl.sha256Hex("rt-ghost"))).thenReturn(null)

        assertThrows<ProblemException> { service.peekForRegistration("rt-ghost") }
    }

    @Test
    fun `peek 返回租户归属与 scope 白名单`() {
        val token = entity(allowedScopes = "[\"crm.read\",\"crm.write\"]")
        `when`(repository.findByTokenHash(RegistrationTokenServiceImpl.sha256Hex("rt-valid"))).thenReturn(token)
        `when`(repository.consume(eq(token.uuid!!), any())).thenReturn(true)

        val consume = service.peekForRegistration("rt-valid")

        assertEquals(42L, consume.tenantId)
        assertEquals(listOf("crm.read", "crm.write"), consume.allowedScopes)
    }

    @Test
    fun `peek 只读不累加使用次数`() {
        val token = entity(maxUses = 2, useCount = 1)
        `when`(repository.findByTokenHash(RegistrationTokenServiceImpl.sha256Hex("rt-valid"))).thenReturn(token)

        val consume = service.peekForRegistration("rt-valid")

        assertEquals(42L, consume.tenantId)
        verify(repository, org.mockito.Mockito.times(0)).consume(any(), any())
    }

    @Test
    fun `consumeRegistration 守卫更新失败返回 false 不抛错`() {
        `when`(repository.consume(eq("0197-token-uuid"), any())).thenReturn(false)

        assertEquals(false, service.consumeRegistration("0197-token-uuid"))
    }

    @Test
    fun `consumeRegistration 成功累加返回 true`() {
        `when`(repository.consume(eq("0197-token-uuid"), any())).thenReturn(true)

        assertEquals(true, service.consumeRegistration("0197-token-uuid"))
    }

    @Test
    fun `sha256Hex 确定性且为小写十六进制`() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            RegistrationTokenServiceImpl.sha256Hex("abc")
        )
        assertEquals(
            RegistrationTokenServiceImpl.sha256Hex("abc"),
            RegistrationTokenServiceImpl.sha256Hex("abc")
        )
    }
}
