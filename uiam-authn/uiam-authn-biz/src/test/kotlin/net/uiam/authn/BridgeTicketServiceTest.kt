package net.uiam.authn

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.service.BridgeTicketService
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap

/**
 * Bridge 一次性票据服务单测（task-6，spec §3.1）：
 *
 * 断言边界说明：本模块既有登录测试均为纯 Mockito 单测（无 Spring 上下文/真实 Redis），
 * 因此 RedisTemplate 以内存 map 模拟（set/get/delete/TTL 语义齐全）。
 *
 * 覆盖：
 * - issue 生成 ≥32 字节 hex 不透明 bridgeToken，key 前缀 authn:bridge:，TTL 60s；
 * - consume 先原子 delete 占位（handOffToken 同款）：删除成功者才消费，读取即删（一次性）；
 * - 并发语义：delete 返回 false（对手已抢先占位）→ 直接 null，杜绝凭证复制；
 * - 二次消费（已删除）返回 null；无效/过期/损坏数据返回 null；
 * - token 值不重复（SecureRandom）。
 */
class BridgeTicketServiceTest {

    // ---------- 内存 Redis ----------
    private class Entry(val value: String, val expiresAtMs: Long)

    private val store = ConcurrentHashMap<String, Entry>()

    private val valueOps: ValueOperations<String, String> =
        mock(ValueOperations::class.java) as ValueOperations<String, String>
    private val redisTemplate: RedisTemplate<String, String> =
        mock(RedisTemplate::class.java) as RedisTemplate<String, String>

    private val service = BridgeTicketService(redisTemplate)

    @BeforeEach
    fun setUp() {
        store.clear()
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)

        `when`(valueOps.set(any(), any(), any<Duration>())).thenAnswer { inv ->
            val key = inv.getArgument<String>(0)
            val value = inv.getArgument<String>(1)
            val ttl = inv.getArgument<Duration>(2)
            store[key] = Entry(value, System.currentTimeMillis() + ttl.toMillis())
            null
        }
        `when`(valueOps.get(any())).thenAnswer { inv ->
            val entry = store[inv.getArgument<String>(0)]
            if (entry == null || entry.expiresAtMs <= System.currentTimeMillis()) null else entry.value
        }
        `when`(redisTemplate.delete(any(String::class.java))).thenAnswer { inv ->
            store.remove(inv.getArgument<String>(0)) != null
        }
    }

    private fun token(jwt: String = "jwt-at") = AuthTokenResp(accessToken = jwt, expiresIn = 300L)

    @Test
    fun `issue 生成不透明 hex token 并以 60s TTL 写入 authn bridge 前缀`() {
        val bridgeToken = service.issue(token("jwt-abc"))

        assertTrue(bridgeToken.length >= 64, "bridgeToken 需 ≥32 字节 hex（64 字符）")
        assertTrue(bridgeToken.all { it in "0123456789abcdef" }, "bridgeToken 必须是 hex 字符集")

        val keyCaptor = ArgumentCaptor.forClass(String::class.java)
        val ttlCaptor = ArgumentCaptor.forClass(Duration::class.java)
        org.mockito.Mockito.verify(valueOps).set(keyCaptor.capture(), any(), ttlCaptor.capture())
        assertEquals("authn:bridge:$bridgeToken", keyCaptor.value, "key 前缀必须为 authn:bridge:")
        assertEquals(Duration.ofSeconds(60), ttlCaptor.value, "TTL 60s")
        assertTrue(store.containsKey("authn:bridge:$bridgeToken"), "票据必须落在 Redis（不落 URL 之外的状态）")
    }

    @Test
    fun `consume 一次性返回签发的 token 并立即删除`() {
        val issued = token("jwt-at-1")
        val bridgeToken = service.issue(issued)

        val consumed = service.consume(bridgeToken)

        assertNotNull(consumed)
        assertEquals("jwt-at-1", consumed!!.accessToken, "consume 必须还原签发时的完整 AuthTokenResp")
        assertEquals(300L, consumed.expiresIn)
        assertNull(store["authn:bridge:$bridgeToken"], "读取后必须立即删除（一次性）")

        // 二次消费失败
        assertNull(service.consume(bridgeToken), "同一 bridgeToken 第二次消费必须失败")
    }

    @Test
    fun `consume 无效或过期票据返回 null`() {
        assertNull(service.consume("nonexistent-token"))
        assertNull(service.consume(""), "空票据无效")

        // 过期条目（expiresAtMs 已过）
        store["authn:bridge:expired"] = Entry("{}", System.currentTimeMillis() - 1)
        assertNull(service.consume("expired"), "过期票据必须返回 null")
    }

    @Test
    fun `consume 损坏数据返回 null 而非抛错`() {
        store["authn:bridge:corrupt"] = Entry("not-a-json{{{", Long.MAX_VALUE)
        assertNull(service.consume("corrupt"))
    }

    @Test
    fun `delete 返回 false（并发输家）时返回 null 不交付 token`() {
        val issued = token("jwt-race")
        val bridgeToken = service.issue(issued)
        val key = "authn:bridge:$bridgeToken"
        assertNotNull(store[key], "前置：票据在 Redis 中")

        // 并发对手已抢先 delete 占位：delete 恒 false（doReturn 精确 key，
        // 避免触发既有 any() 应答把 key 删掉）；get 仍可见（对手也未读到删除后的值）
        org.mockito.Mockito.doReturn(false).`when`(redisTemplate).delete(key)

        assertNull(service.consume(bridgeToken), "并发输家必须拿不到 token（杜绝静默凭证复制）")
    }

    @Test
    fun `连续签发的 token 互不相同`() {
        val a = service.issue(token())
        val b = service.issue(token())
        assertNotEquals(a, b, "SecureRandom 签发的票据不可重复")
    }
}
