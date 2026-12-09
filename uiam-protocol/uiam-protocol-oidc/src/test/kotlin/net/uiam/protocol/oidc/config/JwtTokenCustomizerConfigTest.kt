package net.uiam.protocol.oidc.config

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.jooq.DSLContext
import org.mockito.Mockito
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import net.uiam.authn.domain.UiamUserDetails

/**
 * P1-3：社交登录 details 中的 openid/unionid/identity_uuid 需进入 access token claims。
 *
 * 另覆盖运行时锚定 2026-09-08 的租户锚点回退：password grant 通道 provider 构造的
 * UsernamePasswordAuthenticationToken 不带 details，tenant_id/tenant_code 需从
 * 主体 UiamUserDetails 回退，否则资源端拿不到租户上下文。
 */
class JwtTokenCustomizerConfigTest {

    private val config = JwtTokenCustomizerConfig(Mockito.mock(DSLContext::class.java))

    private fun authWithDetails(details: Map<String, Any>): Any =
        UsernamePasswordAuthenticationToken("weapp-oX", null).apply { setDetails(details) }

    /** password grant 场景的主体：带租户锚点、无 details（provider 构造 3 参 token） */
    private class PrincipalWithTenant(
        override val userId: String,
        override val tenantId: String?,
        override val tenantCode: String,
    ) : UiamUserDetails {
        override fun getAuthorities(): MutableCollection<out GrantedAuthority> = mutableListOf()
        override fun getPassword(): String = ""
        override fun getUsername(): String = "user-$userId"
        override fun isAccountNonExpired() = true
        override fun isAccountNonLocked() = true
        override fun isCredentialsNonExpired() = true
        override fun isEnabled() = true
        override val spaceId: String? = null
    }

    private fun authWithPrincipal(p: Any): Any = UsernamePasswordAuthenticationToken(p, "", mutableListOf())

    @Test
    fun `password grant 主体携带租户锚点时 token 落 tenant_id 与 tenant_code`() {
        val auth = authWithPrincipal(PrincipalWithTenant("9001", "200", "crm-10001"))
        val builder = JwtClaimsSet.builder()
        config.customizeHumanToken(builder, "9001", auth)
        val claims = builder.build().claims
        assertEquals("200", claims["tenant_id"]?.toString())
        assertEquals("crm-10001", claims["tenant_code"])
    }

    @Test
    fun `details 优先于主体租户锚点`() {
        val auth = UsernamePasswordAuthenticationToken(
            PrincipalWithTenant("9001", "200", "crm-10001"), "", mutableListOf()
        ).apply { setDetails(mapOf("tenant_id" to "999", "tenant_code" to "other")) }
        val builder = JwtClaimsSet.builder()
        config.customizeHumanToken(builder, "9001", auth)
        val claims = builder.build().claims
        assertEquals("999", claims["tenant_id"]?.toString())
        assertEquals("other", claims["tenant_code"])
    }

    @Test
    fun `无租户锚点时不产生空 tenant claims`() {
        val auth = authWithPrincipal(PrincipalWithTenant("9001", null, ""))
        val builder = JwtClaimsSet.builder().claim("sub", "u")
        config.customizeHumanToken(builder, "9001", auth)
        val claims = builder.build().claims
        assertNull(claims["tenant_id"])
        assertNull(claims["tenant_code"])
    }

    @Test
    fun `openid unionid identity_uuid 从 details 进入 claims`() {
        val builder = JwtClaimsSet.builder()
        config.applySocialClaims(builder, authWithDetails(mapOf(
            "openid" to "oX-1", "unionid" to "uX-1", "identity_uuid" to "id-uuid-1",
        )))
        val claims = builder.build().claims
        assertEquals("oX-1", claims["openid"])
        assertEquals("uX-1", claims["unionid"])
        assertEquals("id-uuid-1", claims["identity_uuid"])
    }

    @Test
    fun `details 无社交字段时不产生空 claims`() {
        val builder = JwtClaimsSet.builder().claim("sub", "u")
        config.applySocialClaims(builder, authWithDetails(mapOf("user_id" to "77")))
        val claims = builder.build().claims
        assertNull(claims["openid"])
        assertNull(claims["unionid"])
        assertNull(claims["identity_uuid"])
    }

    @Test
    fun `null principal 安全跳过`() {
        val builder = JwtClaimsSet.builder().claim("sub", "u")
        config.applySocialClaims(builder, null)
        assertNull(builder.build().claims["openid"])
    }
}
