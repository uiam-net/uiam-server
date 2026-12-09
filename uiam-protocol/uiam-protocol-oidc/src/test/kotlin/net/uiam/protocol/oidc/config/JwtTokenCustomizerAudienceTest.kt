package net.uiam.protocol.oidc.config

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.oauth2.jwt.JwtClaimsSet

/**
 * audience 闭环（spec §7 #1）：exchange 请求的 audience 参数必须落到 JWT 的 aud claim。
 */
class JwtTokenCustomizerAudienceTest {

    private fun detailsAuth(details: Map<String, Any>): UsernamePasswordAuthenticationToken =
        UsernamePasswordAuthenticationToken("user", null).apply {
            this.details = details
        }

    @Test
    fun `audience details list becomes aud claim`() {
        val jwt = JwtClaimsSet.builder()
        JwtTokenCustomizerConfig.applyExchangeAudience(
            jwt,
            detailsAuth(mapOf("audience" to listOf("uiam-mcp", "crm-api")))
        )
        assertEquals(listOf("uiam-mcp", "crm-api"), jwt.build().audience)
    }

    @Test
    fun `no audience details leaves aud unset`() {
        val jwt = JwtClaimsSet.builder().claim("sub", "u1")
        JwtTokenCustomizerConfig.applyExchangeAudience(jwt, detailsAuth(emptyMap()))
        assertNull(jwt.build().audience)
    }

    @Test
    fun `non authentication principal is ignored`() {
        // 注：JwtClaimsSet.Builder.build() 拒绝空 claims（IllegalArgumentException），
        // 故 seed 一个 sub；断言重点是 aud 不被写入。
        val jwt = JwtClaimsSet.builder().claim("sub", "u1")
        JwtTokenCustomizerConfig.applyExchangeAudience(jwt, "not-an-authentication")
        assertNull(jwt.build().audience)
    }
}
