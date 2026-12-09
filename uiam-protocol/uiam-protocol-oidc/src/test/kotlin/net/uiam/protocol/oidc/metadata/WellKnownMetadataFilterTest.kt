package net.uiam.protocol.oidc.metadata

import tools.jackson.databind.json.JsonMapper
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.mock.web.MockFilterChain
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse

/**
 * 根路径 well-known 元数据注入 filter 单测（S091）：
 *
 * 命中 /.well-known/oauth-authorization-server 与 /.well-known/openid-configuration 时
 * 写出含 registration_endpoint 的完整元数据并短路（不再链后，压过 SAS 自带元数据端点）；
 * 其余路径放行。这是 Codex/rmcp 发现序列（只探测根路径）能走到 DCR 的前提。
 */
class WellKnownMetadataFilterTest {

    private val metadata = mapOf<String, Any>(
        "issuer" to "https://iam.example.com",
        "registration_endpoint" to "https://iam.example.com/oidc/register",
        "token_endpoint" to "https://iam.example.com/oidc/token"
    )

    private val filter = WellKnownMetadataFilter({ metadata })

    private fun get(path: String): MockHttpServletRequest =
        MockHttpServletRequest("GET", path).apply { requestURI = path; servletPath = path }

    @Test
    fun `命中 oauth-authorization-server 写出含 registration_endpoint 的元数据并短路`() {
        val response = MockHttpServletResponse()
        val chain = MockFilterChain()

        filter.doFilter(get("/.well-known/oauth-authorization-server"), response, chain)

        assertEquals(200, response.status)
        val body = JsonMapper.builder().build().readValue(response.contentAsString, Map::class.java)
        assertEquals("https://iam.example.com/oidc/register", body["registration_endpoint"])
        assertEquals("https://iam.example.com", body["issuer"])
        assertNullRequest(chain)
    }

    @Test
    fun `命中 openid-configuration 同样注入`() {
        val response = MockHttpServletResponse()
        val chain = MockFilterChain()

        filter.doFilter(get("/.well-known/openid-configuration"), response, chain)

        assertEquals(200, response.status)
        assertTrue(response.contentAsString.contains("registration_endpoint"))
        assertNullRequest(chain)
    }

    @Test
    fun `未命中路径放行到链后`() {
        val chain1 = MockFilterChain()
        filter.doFilter(get("/v1/oidc/.well-known/openid-configuration"), MockHttpServletResponse(), chain1)
        val chain2 = MockFilterChain()
        filter.doFilter(get("/oidc/authorize"), MockHttpServletResponse(), chain2)

        // MockFilterChain：放行时 request 非 null（到达链后）；一次性，不可复用
        assertNotNull(chain1.request)
        assertNotNull(chain2.request)
    }

    private fun assertNullRequest(chain: MockFilterChain) {
        // MockFilterChain：短路时 request 为 null（未进入链后）
        check(chain.request == null) { "请求不应进入链后 filter（应被短路）" }
    }
}
