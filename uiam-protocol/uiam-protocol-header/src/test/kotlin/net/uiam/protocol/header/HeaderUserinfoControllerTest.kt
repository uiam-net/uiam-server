package net.uiam.protocol.header

import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpStatus
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtValidationException
import net.uiam.protocol.header.controller.HeaderUserinfoController
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Header userinfo 端点契约测试（app-protocol-adapter task-7）。
 *
 * 验证：200 标准 claims（缺失 claim 省略键而非 null）、缺失/无效 Bearer → 401、
 * JwtDecoder bean 缺失 → 503（启动不失败）。
 */
class HeaderUserinfoControllerTest {

    private class StubJwtDecoder(private val action: (String) -> Jwt) : JwtDecoder {
        override fun decode(token: String): Jwt = action(token)
    }

    private class StubObjectProvider(private val decoder: JwtDecoder?) : ObjectProvider<JwtDecoder> {
        override fun getIfAvailable(): JwtDecoder? = decoder
    }

    private fun controller(decoder: JwtDecoder?) = HeaderUserinfoController(StubObjectProvider(decoder))

    private fun jwt(vararg claims: Pair<String, Any>): Jwt {
        val builder = Jwt.withTokenValue("token-value").header("alg", "RS256")
        claims.forEach { (name, value) -> builder.claim(name, value) }
        return builder.build()
    }

    @Test
    fun `valid token returns standard claims with sub and preferred_username`() {
        val decoder = StubJwtDecoder {
            jwt("sub" to "user-uuid-1", "preferred_username" to "alice")
        }

        val response = controller(decoder).userinfo("Bearer token-value")

        assertEquals(HttpStatus.OK, response.statusCode)
        assertEquals("user-uuid-1", response.body?.get("sub"))
        assertEquals("alice", response.body?.get("preferred_username"))
    }

    @Test
    fun `missing claims are omitted from response instead of null`() {
        val decoder = StubJwtDecoder {
            jwt("sub" to "user-uuid-1")
        }

        val response = controller(decoder).userinfo("Bearer token-value")
        val body = response.body!!

        assertEquals(HttpStatus.OK, response.statusCode)
        assertFalse(body.containsKey("email"), "missing email claim must be omitted")
        assertFalse(body.containsKey("name"), "missing name claim must be omitted")
        assertFalse(body.containsKey("preferred_username"), "missing preferred_username claim must be omitted")
    }

    @Test
    fun `missing authorization header returns 401`() {
        val decoder = StubJwtDecoder { throw IllegalStateException("should not be called") }

        val response = controller(decoder).userinfo(null)

        assertEquals(HttpStatus.UNAUTHORIZED, response.statusCode)
    }

    @Test
    fun `non-bearer authorization header returns 401`() {
        val decoder = StubJwtDecoder { throw IllegalStateException("should not be called") }

        val response = controller(decoder).userinfo("Basic dXNlcjpwYXNz")

        assertEquals(HttpStatus.UNAUTHORIZED, response.statusCode)
    }

    @Test
    fun `invalid token returns 401`() {
        val decoder = StubJwtDecoder { throw JwtValidationException("expired", emptyList()) }

        val response = controller(decoder).userinfo("Bearer bad-token")

        assertEquals(HttpStatus.UNAUTHORIZED, response.statusCode)
        assertEquals("invalid_token", response.body?.get("error"))
        assertTrue(response.headers.getFirst("WWW-Authenticate") != null)
    }

    @Test
    fun `jwt decoder absent returns 503 instead of failing startup`() {
        val response = controller(null).userinfo("Bearer token-value")

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, response.statusCode)
        assertEquals("jwt_decoder_unavailable", response.body?.get("error"))
    }
}
