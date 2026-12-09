package net.uiam.authn

import jakarta.servlet.http.HttpServletRequest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.support.QrClientIpResolver

/**
 * 可信代理感知的客户端 IP 解析（review R1 I1）。
 *
 * 不变量：
 * - remoteAddr 不在可信代理清单内时，X-Forwarded-For 等可伪造头一律忽略；
 * - remoteAddr 命中可信代理时，取 XFF 最右一个非可信地址；
 * - 链上全部可信时取最左（原始客户端声明）；XFF 缺失回退 remoteAddr。
 */
class QrClientIpResolverTest {

    private fun request(remoteAddr: String, xff: String? = null): HttpServletRequest =
        mock(HttpServletRequest::class.java).apply {
            `when`(this.remoteAddr).thenReturn(remoteAddr)
            `when`(this.getHeader("X-Forwarded-For")).thenReturn(xff)
        }

    @Test
    fun `direct remote address ignores spoofed xff when not in trusted list`() {
        val resolver = QrClientIpResolver("10.0.0.0/8")
        assertEquals(
            "198.51.100.1",
            resolver.resolve(request(remoteAddr = "198.51.100.1", xff = "1.2.3.4, 10.0.0.9")),
            "remoteAddr 非可信代理时必须忽略 XFF（防伪造限流/审计锚点）"
        )
    }

    @Test
    fun `empty trusted proxies never trusts xff`() {
        val resolver = QrClientIpResolver("")
        assertEquals("192.0.2.9", resolver.resolve(request("192.0.2.9", xff = "1.2.3.4")))
    }

    @Test
    fun `trusted proxy remote takes rightmost non-trusted xff hop`() {
        val resolver = QrClientIpResolver("10.0.0.0/8, 172.16.5.5")
        assertEquals(
            "203.0.113.55",
            resolver.resolve(request(remoteAddr = "172.16.5.5", xff = "203.0.113.55, 10.0.0.9, 172.16.5.5")),
            "从最右往左跳过可信代理跳数，取第一个非可信地址"
        )
    }

    @Test
    fun `all trusted chain falls back to leftmost hop`() {
        val resolver = QrClientIpResolver("10.0.0.0/8")
        assertEquals(
            "10.0.0.2",
            resolver.resolve(request(remoteAddr = "10.0.0.1", xff = "10.0.0.2, 10.0.0.3, 10.0.0.1")),
            "链上全部可信时取最左（原始客户端声明）"
        )
    }

    @Test
    fun `trusted remote without xff returns remote address`() {
        val resolver = QrClientIpResolver("10.0.0.0/8")
        assertEquals("10.0.0.1", resolver.resolve(request("10.0.0.1", xff = null)))
        assertEquals("10.0.0.1", resolver.resolve(request("10.0.0.1", xff = "  ")))
    }

    @Test
    fun `ipv4-mapped ipv6 remote matches ipv4 cidr`() {
        val resolver = QrClientIpResolver("10.0.0.0/8")
        assertEquals(
            "203.0.113.77",
            resolver.resolve(request(remoteAddr = "::ffff:10.0.0.9", xff = "203.0.113.77, 10.0.0.9")),
            "IPv4-mapped IPv6 remoteAddr 应归一后命中 IPv4 CIDR"
        )
    }

    @Test
    fun `invalid cidr entries are skipped and valid ones still apply`() {
        val resolver = QrClientIpResolver("not-a-cidr, 10.0.0.0/8")
        assertEquals(
            "203.0.113.55",
            resolver.resolve(request(remoteAddr = "10.0.0.9", xff = "203.0.113.55, 10.0.0.9"))
        )
    }

    @Test
    fun `cidr prefix boundary is honored`() {
        val resolver = QrClientIpResolver("10.1.2.3/32")
        // remote 10.1.2.3 可信：取 XFF；remote 10.1.2.4（同网段外）不可信：忽略 XFF
        assertEquals("203.0.113.55", resolver.resolve(request("10.1.2.3", xff = "203.0.113.55")))
        assertEquals("10.1.2.4", resolver.resolve(request("10.1.2.4", xff = "203.0.113.55")))
    }
}
