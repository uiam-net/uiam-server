package net.uiam.authn.support

import jakarta.servlet.http.HttpServletRequest
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component
import java.net.InetAddress

/**
 * QR 端点客户端 IP 解析器（可信代理感知，限流与审计同源）。
 *
 * 解析规则：
 * - remoteAddr 不在可信代理清单（`uiam.authn.qr.trusted-proxies`，CIDR，默认空）内时，
 *   **一律**返回 remoteAddr——X-Forwarded-For/X-Real-IP 等请求头可被任意客户端伪造，
 *   不可作为直连场景的限流/审计锚点；
 * - remoteAddr 命中可信代理时，从 X-Forwarded-For **最右往左**跳过可信代理跳数，
 *   取第一个非可信地址为客户端地址；全部可信时取最左（链路起点的原始客户端声明）；
 * - XFF 缺失时回退 remoteAddr。
 *
 * IPv4/IPv6 均支持；IPv4-mapped IPv6（::ffff:a.b.c.d）按 IPv4 归一后比对。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
@Component
class QrClientIpResolver(
    @Value("\${uiam.authn.qr.trusted-proxies:}") trustedProxiesRaw: String,
) {

    private val logger = LoggerFactory.getLogger(QrClientIpResolver::class.java)

    private val trustedRanges: List<CidrRange> = parseTrustedProxies(trustedProxiesRaw)

    /** 解析客户端 IP：可信代理链内取 XFF 最右非可信地址，否则一律 remoteAddr */
    fun resolve(request: HttpServletRequest): String {
        val remoteAddr = request.remoteAddr
        if (remoteAddr.isNullOrBlank()) return "unknown"
        if (!isTrusted(remoteAddr)) return remoteAddr

        val forwarded = request.getHeader(X_FORWARDED_FOR)
        if (forwarded.isNullOrBlank()) return remoteAddr

        val hops = forwarded.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        if (hops.isEmpty()) return remoteAddr

        for (index in hops.indices.reversed()) {
            val hop = hops[index]
            if (!isTrusted(hop)) return hop
        }
        // 链上全部为可信代理：取最左（原始客户端声明）
        return hops.first()
    }

    private fun isTrusted(address: String): Boolean =
        trustedRanges.any { it.matches(address) }

    private fun parseTrustedProxies(raw: String): List<CidrRange> =
        raw.split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .mapNotNull { entry ->
                try {
                    CidrRange(entry)
                } catch (e: Exception) {
                    logger.warn("忽略非法的可信代理 CIDR 配置: {} ({})", entry, e.message)
                    null
                }
            }

    companion object {
        private const val X_FORWARDED_FOR = "X-Forwarded-For"
    }
}

/**
 * CIDR 网段（自实现，Spring Security 7 已移除 servlet 侧 IpSubnetMatcher）。
 * 支持 `a.b.c.d/len`、`a.b.c.d`、IPv6 及 IPv4-mapped 归一。
 */
internal class CidrRange(cidr: String) {

    private val networkBytes: ByteArray
    private val prefixLength: Int

    init {
        require(cidr.matches(IP_LIKE)) { "非法 CIDR: $cidr" }
        val slash = cidr.indexOf('/')
        val addressText = if (slash >= 0) cidr.substring(0, slash) else cidr
        val parsed = InetAddress.getByName(addressText)
        val bytes = unmapIpv4Mapped(parsed.address)
        networkBytes = bytes
        prefixLength = if (slash >= 0) {
            val bits = cidr.substring(slash + 1).toInt()
            require(bits in 0..bytes.size * 8) { "非法前缀长度: $cidr" }
            bits
        } else {
            bytes.size * 8
        }
    }

    /** 地址是否落在网段内；解析失败（非 IP 文本）一律 false */
    fun matches(address: String): Boolean {
        if (!address.matches(IP_LIKE)) return false
        val bytes = try {
            unmapIpv4Mapped(InetAddress.getByName(address).address)
        } catch (e: Exception) {
            return false
        }
        if (bytes.size != networkBytes.size) return false
        return prefixMatches(networkBytes, bytes, prefixLength)
    }

    private fun prefixMatches(network: ByteArray, candidate: ByteArray, bits: Int): Boolean {
        val fullBytes = bits / 8
        if (fullBytes > 0 && !network.copyOfRange(0, fullBytes).contentEquals(candidate.copyOfRange(0, fullBytes))) {
            return false
        }
        val remainderBits = bits % 8
        if (remainderBits == 0) return true
        val mask = (0xFF shl (8 - remainderBits)) and 0xFF
        return (network[fullBytes].toInt() and mask) == (candidate[fullBytes].toInt() and mask)
    }

    /** IPv4-mapped IPv6（::ffff:a.b.c.d）归一为 4 字节 IPv4 */
    private fun unmapIpv4Mapped(bytes: ByteArray): ByteArray {
        val mapped = bytes.size == 16 &&
            (0..9).all { bytes[it].toInt() == 0 } &&
            bytes[10].toInt() == 0xff && bytes[11].toInt() == 0xff
        return if (mapped) bytes.copyOfRange(12, 16) else bytes
    }

    companion object {
        /** 只接受形如 IP/CIDR 的文本（数字/十六进制/点/冒号/斜杠），避免 InetAddress 对主机名做 DNS 解析 */
        private val IP_LIKE = Regex("^[0-9a-fA-F.:%\\[\\]/]+$")
    }
}
