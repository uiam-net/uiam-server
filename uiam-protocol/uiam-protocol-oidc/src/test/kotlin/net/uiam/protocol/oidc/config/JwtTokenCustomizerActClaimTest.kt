package net.uiam.protocol.oidc.config

import org.jooq.DSLContext
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.oauth2.jwt.JwtClaimsSet

/**
 * RFC 8693 act claim 形态守卫（GW-0 缺陷回归）：customizer 必须把 provider 塞进
 * details 的 act map **原样 emit 为 JWT 的嵌套 object**。
 *
 * 历史缺陷：act 曾经 [JwtTokenCustomizerConfig] 的字符串提取器（toString）走一遍，
 * JWT 里 act 变成字符串——资源端 `claims["act"] as? Map` 永远为 null，
 * x-uiam-actor / x-uiam-act-chain 注入头永不出现。
 */
class JwtTokenCustomizerActClaimTest {

    private val config = JwtTokenCustomizerConfig(Mockito.mock(DSLContext::class.java))

    private fun detailsAuth(details: Map<String, Any>): UsernamePasswordAuthenticationToken =
        UsernamePasswordAuthenticationToken("user-1", null).apply { this.details = details }

    @Test
    fun `act map in details is emitted as jwt object not string`() {
        val jwt = JwtClaimsSet.builder().claim("sub", "user-1")
        val act = mapOf("sub" to "agent-1", "client_id" to "agent-1")

        config.customizeHumanToken(
            jwt,
            "user-1",
            detailsAuth(mapOf("tenant_id" to "1", "act" to act))
        )

        val emitted = jwt.build().claims["act"]
        // 形态必须是 Map（RFC 8693 object），且内容原样保留——字符串形态即回归
        assertTrue(emitted is Map<*, *>, "act claim 必须是 object，实际是 ${emitted?.javaClass}")
        assertEquals(act, emitted)
    }

    @Test
    fun `nested act chain is preserved as nested object`() {
        val jwt = JwtClaimsSet.builder().claim("sub", "user-1")
        val innerAct = mapOf("sub" to "agent-1")
        val outerAct = mapOf("sub" to "agent-2", "client_id" to "agent-2", "act" to innerAct)

        config.customizeHumanToken(
            jwt,
            "user-1",
            detailsAuth(mapOf("act" to outerAct))
        )

        val emitted = jwt.build().claims["act"]
        assertTrue(emitted is Map<*, *>)
        assertEquals(outerAct, emitted)
        // 多跳链的嵌套层也是 object（agent2 → agent1 → user）
        val nested = (emitted as Map<*, *>)["act"]
        assertTrue(nested is Map<*, *>, "嵌套 act 必须是 object，实际是 ${nested?.javaClass}")
    }

    @Test
    fun `no act in details leaves act claim unset`() {
        val jwt = JwtClaimsSet.builder().claim("sub", "user-1")

        config.customizeHumanToken(jwt, "user-1", detailsAuth(mapOf("tenant_id" to "1")))

        assertEquals(null, jwt.build().claims["act"])
    }

    @Test
    fun `delegated exchange product carries principal_type machine with user sub`() {
        // GW-1 缺陷回归：exchange delegation 产物此前丢 principal_type → McpAccessGuard 的
        // AIC 门禁对委托链空转（SUSPENDED Agent 过决策端点）。修复后产物必须带
        // principal_type=machine + client_id/azp（act 的立即行为人），且 sub 仍是用户。
        val jwt = JwtClaimsSet.builder()
        val act = mapOf("sub" to "agent-1", "client_id" to "agent-1")

        config.customizeHumanToken(
            jwt,
            "user-1",
            detailsAuth(mapOf("tenant_id" to "7", "act" to act))
        )

        val claims = jwt.build().claims
        assertEquals("machine", claims["principal_type"])
        assertEquals("agent-1", claims["client_id"])
        assertEquals("agent-1", claims["azp"])
        assertEquals("7", claims["tenant_id"])
        // sub 仍是用户（act 才是 agent），act 保持 RFC 8693 object 形态
        assertEquals("user-1", claims["sub"])
        assertEquals(act, claims["act"])
        assertTrue(claims["act"] is Map<*, *>)
    }

    @Test
    fun `acting client id falls back to act sub when client_id absent`() {
        val jwt = JwtClaimsSet.builder().claim("sub", "user-1")

        config.customizeHumanToken(
            jwt,
            "user-1",
            detailsAuth(mapOf("act" to mapOf("sub" to "agent-1")))
        )

        val claims = jwt.build().claims
        assertEquals("machine", claims["principal_type"])
        assertEquals("agent-1", claims["client_id"])
        assertEquals("agent-1", claims["azp"])
    }

    @Test
    fun `plain human login is not marked machine`() {
        // 非 exchange 的人类登录（无 act）不得被误标 machine
        val jwt = JwtClaimsSet.builder().claim("sub", "user-1")

        config.customizeHumanToken(jwt, "user-1", detailsAuth(mapOf("tenant_id" to "1")))

        val claims = jwt.build().claims
        assertEquals(null, claims["principal_type"])
        assertEquals(null, claims["client_id"])
        assertEquals(null, claims["azp"])
    }
}
