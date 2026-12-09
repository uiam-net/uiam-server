package net.uiam.authn.security

import org.slf4j.LoggerFactory
import java.net.InetAddress

/**
 * IP 规则匹配（纯函数，ip-blacklist-enforcement P6）。
 *
 * 支持精确 IP（v4/v6）与 CIDR（v4/v6）。仅接受 IP 字面量文本（数字/hex/点/冒号），
 * 主机名一律不匹配——既避免误拦也避免 InetAddress 的 DNS 查询；规则文本非法视为不匹配。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
object IpRuleMatcher {

    private val logger = LoggerFactory.getLogger(IpRuleMatcher::class.java)

    /** IP 字面量白名单字符：数字、hex、点、冒号（防主机名触发 DNS 查询） */
    private val IP_LITERAL = Regex("[0-9a-fA-F:.]+")

    fun matches(clientIp: String?, rule: String?): Boolean {
        if (clientIp.isNullOrBlank() || rule.isNullOrBlank()) return false
        val addr = parseLiteral(clientIp) ?: return false
        val ruleText = rule.trim()
        return if (ruleText.contains('/')) matchesCidr(addr, ruleText) else matchesExact(addr, ruleText)
    }

    private fun matchesExact(addr: InetAddress, ruleText: String): Boolean {
        val ruleAddr = parseLiteral(ruleText) ?: return false
        return addr == ruleAddr
    }

    private fun matchesCidr(addr: InetAddress, ruleText: String): Boolean {
        val slash = ruleText.indexOf('/')
        val networkAddr = parseLiteral(ruleText.substring(0, slash)) ?: return false
        val prefixLen = ruleText.substring(slash + 1).toIntOrNull() ?: return false
        val addrBytes = addr.address
        val netBytes = networkAddr.address
        if (addrBytes.size != netBytes.size) return false
        if (prefixLen < 0 || prefixLen > addrBytes.size * 8) return false
        val fullBytes = prefixLen / 8
        val remainderBits = prefixLen % 8
        for (i in 0 until fullBytes) {
            if (addrBytes[i] != netBytes[i]) return false
        }
        if (remainderBits != 0 && fullBytes < addrBytes.size) {
            val mask = (0xFF shl (8 - remainderBits)) and 0xFF
            if ((addrBytes[fullBytes].toInt() and mask) != (netBytes[fullBytes].toInt() and mask)) {
                return false
            }
        }
        return true
    }

    private fun parseLiteral(text: String): InetAddress? {
        val trimmed = text.trim()
        if (!IP_LITERAL.matches(trimmed)) return null
        return try {
            InetAddress.getByName(trimmed)
        } catch (e: Exception) {
            logger.debug("IP 字面量解析失败: {}", trimmed)
            null
        }
    }
}
