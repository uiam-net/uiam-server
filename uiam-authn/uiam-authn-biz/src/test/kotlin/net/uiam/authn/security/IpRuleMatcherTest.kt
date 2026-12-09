package net.uiam.authn.security

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * IP 规则匹配单测（纯函数：精确 IP + CIDR，v4/v6，malformed 不匹配）。
 */
class IpRuleMatcherTest {

    @Test
    fun `exact ipv4 match and mismatch`() {
        assertTrue(IpRuleMatcher.matches("1.2.3.4", "1.2.3.4"))
        assertFalse(IpRuleMatcher.matches("1.2.3.5", "1.2.3.4"))
    }

    @Test
    fun `cidr v4 contains and excludes`() {
        assertTrue(IpRuleMatcher.matches("192.168.1.66", "192.168.1.0/24"))
        assertFalse(IpRuleMatcher.matches("192.168.2.66", "192.168.1.0/24"))
        assertTrue(IpRuleMatcher.matches("10.0.0.1", "10.0.0.1/32"))
        assertFalse(IpRuleMatcher.matches("10.0.0.2", "10.0.0.1/32"))
        assertTrue(IpRuleMatcher.matches("172.16.9.9", "172.16.0.0/12"))
    }

    @Test
    fun `ipv6 exact and cidr`() {
        assertTrue(IpRuleMatcher.matches("::1", "::1"))
        assertTrue(IpRuleMatcher.matches("::1", "::1/128"))
        assertFalse(IpRuleMatcher.matches("::2", "::1/128"))
        assertTrue(IpRuleMatcher.matches("2001:db8:0:0:0:0:0:1", "2001:db8::/32"))
        assertFalse(IpRuleMatcher.matches("2001:db9::1", "2001:db8::/32"))
    }

    @Test
    fun `address family mismatch never matches`() {
        assertFalse(IpRuleMatcher.matches("1.2.3.4", "::1/128"))
        assertFalse(IpRuleMatcher.matches("::1", "1.2.3.0/24"))
    }

    @Test
    fun `malformed rules never match`() {
        assertFalse(IpRuleMatcher.matches("1.2.3.4", "not-an-ip"))
        assertFalse(IpRuleMatcher.matches("1.2.3.4", "example.com"))
        assertFalse(IpRuleMatcher.matches("1.2.3.4", "1.2.3.0/xx"))
        assertFalse(IpRuleMatcher.matches("1.2.3.4", "1.2.3.0/40"))
        assertFalse(IpRuleMatcher.matches("1.2.3.4", "1.2.3.4.5"))
    }

    @Test
    fun `null or blank inputs never match`() {
        assertFalse(IpRuleMatcher.matches(null, "1.2.3.4"))
        assertFalse(IpRuleMatcher.matches("", "1.2.3.4"))
        assertFalse(IpRuleMatcher.matches("1.2.3.4", null))
        assertFalse(IpRuleMatcher.matches("1.2.3.4", ""))
    }
}
