package net.uiam.core.util

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Test
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import kotlin.test.assertEquals

class SecurityUtilsTest {

    @AfterEach
    fun tearDown() {
        SecurityContextHolder.clearContext()
    }

    private fun withJwt(jwt: Jwt) {
        val context = SecurityContextHolder.createEmptyContext()
        context.authentication = JwtAuthenticationToken(jwt)
        SecurityContextHolder.setContext(context)
    }

    @Test
    fun `user_id claim wins over subject`() {
        val jwt = Jwt.withTokenValue("token-1")
            .header("alg", "RS256")
            .subject("alice")
            .claim("user_id", "123")
            .build()
        withJwt(jwt)

        assertEquals("123", SecurityUtils.getCurrentUserId())
    }

    @Test
    fun `membership_id claim is used for machine token whose sub is client_id`() {
        val jwt = Jwt.withTokenValue("token-2")
            .header("alg", "RS256")
            .subject("e2e-m2m-app-client")
            .claim("membership_id", "456")
            .build()
        withJwt(jwt)

        assertEquals("456", SecurityUtils.getCurrentUserId())
    }

    @Test
    fun `falls back to subject when neither user_id nor membership_id is present`() {
        val jwt = Jwt.withTokenValue("token-3")
            .header("alg", "RS256")
            .subject("abc")
            .build()
        withJwt(jwt)

        assertEquals("abc", SecurityUtils.getCurrentUserId())
    }

    @Test
    fun `blank user_id claim falls through to membership_id`() {
        val jwt = Jwt.withTokenValue("token-4")
            .header("alg", "RS256")
            .subject("alice")
            .claim("user_id", "   ")
            .claim("membership_id", "789")
            .build()
        withJwt(jwt)

        assertEquals("789", SecurityUtils.getCurrentUserId())
    }
}
