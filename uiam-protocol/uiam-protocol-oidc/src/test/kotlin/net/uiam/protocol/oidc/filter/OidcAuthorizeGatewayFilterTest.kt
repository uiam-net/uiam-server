package net.uiam.protocol.oidc.filter

import jakarta.servlet.FilterChain
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.beans.factory.ObjectProvider
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.mock.web.MockFilterChain
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.web.servlet.HandlerExceptionResolver
import org.springframework.web.servlet.ModelAndView
import net.uiam.core.service.security.TenantStatusGuard
import net.uiam.core.service.security.TenantSuspendedException
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.json.JsonMapper
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * [OidcAuthorizeGatewayFilter] 单元测试：
 * - Phase 1：无效/缺失/停用 client_id、停用租户、缺失/未注册 redirect_uri -> HTTP 400/403 problem+json，不重定向、无 Set-Cookie
 * - Phase 2：已校验 client_id + redirect_uri 下，不支持的 response_type / 缺失 grant / 非法或空 scope /
 *   缺失或非 S256 PKCE / 冲突 prompt -> RFC 6749 §4.1.2.1 302 回 redirect_uri?error=...&state=...
 * - Phase 3：合法 GET 与 form-encoded POST -> 302 到 ${uiam.portal.base-url}/authorize?<preserved params>，
 *   带 Cache-Control: no-store、Pragma: no-cache，零 Set-Cookie，不创建 HttpSession
 */
class OidcAuthorizeGatewayFilterTest {

    private val registeredClientRepository = Mockito.mock(RegisteredClientRepository::class.java)
    private val tenantStatusGuard = Mockito.mock(TenantStatusGuard::class.java)
    private val objectMapper = JsonMapper.builder().build()

    private val portalBaseUrl = "https://auth.uiam.net"

    private fun newFilter(
        exceptionResolvers: ObjectProvider<HandlerExceptionResolver>? = null,
        baseUrl: String = portalBaseUrl,
    ) = OidcAuthorizeGatewayFilter(
        registeredClientRepository = registeredClientRepository,
        tenantStatusGuard = tenantStatusGuard,
        portalBaseUrl = baseUrl,
        authorizationEndpointUri = "/oidc/authorize",
        exceptionResolvers = exceptionResolvers,
    )

    private fun validClient(
        clientId: String = "spa-client",
        redirectUris: Set<String> = setOf("https://rp.example.com/callback"),
        scopes: Set<String> = setOf("openid", "profile", "email"),
        requireProofKey: Boolean = true,
        grantTypes: Set<AuthorizationGrantType> = setOf(AuthorizationGrantType.AUTHORIZATION_CODE),
        tenantId: Long? = 100L,
    ): RegisteredClient {
        return RegisteredClient.withId("app-1")
            .clientId(clientId)
            .authorizationGrantTypes { it.addAll(grantTypes) }
            .redirectUris { it.addAll(redirectUris) }
            .scopes { it.addAll(scopes) }
            .clientSettings(
                ClientSettings.builder()
                    .requireProofKey(requireProofKey)
                    .apply {
                        if (tenantId != null) {
                            setting("uiam.tenant_id", tenantId)
                        }
                    }
                    .build()
            )
            .build()
    }

    @Test
    fun `valid GET authorize redirects 302 to portal authorize with preserved params and zero cookies`() {
        val client = validClient()
        Mockito.`when`(registeredClientRepository.findByClientId("spa-client")).thenReturn(client)

        val request = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("response_type", "code")
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://rp.example.com/callback")
            addParameter("scope", "openid profile")
            addParameter("state", "st-123")
            addParameter("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
            addParameter("code_challenge_method", "S256")
            addParameter("nonce", "n-456")
            addParameter("resource", "https://api.example.com/mcp")
            addParameter("resource", "urn:uiam:orders")
            addParameter("tenant_code", "acme")
            addParameter("prompt", "consent")
            addParameter("login_hint", "alice@acme.com")
            addParameter("extra_ignored", "should-not-forward")
        }
        val response = MockHttpServletResponse()
        val chain = Mockito.mock(FilterChain::class.java)

        newFilter(baseUrl = "$portalBaseUrl/").doFilter(request, response, chain)

        Mockito.verifyNoInteractions(chain)
        Mockito.verify(tenantStatusGuard).requireActive(100L)
        assertEquals(302, response.status)
        assertEquals("no-store", response.getHeader(HttpHeaders.CACHE_CONTROL))
        assertEquals("no-cache", response.getHeader(HttpHeaders.PRAGMA))
        assertTrue(response.getHeaders(HttpHeaders.SET_COOKIE).isEmpty(), "不得发出任何 Set-Cookie")
        assertNull(request.getSession(false), "不得创建 HttpSession")

        val location = response.getHeader(HttpHeaders.LOCATION)
        assertNotNull(location)
        val uri = URI(location!!)
        assertEquals("https", uri.scheme)
        assertEquals("auth.uiam.net", uri.host)
        assertEquals("/authorize", uri.path)

        val params = parseQueryMulti(uri.rawQuery)
        assertEquals(listOf("code"), params["response_type"])
        assertEquals(listOf("spa-client"), params["client_id"])
        assertEquals(listOf("https://rp.example.com/callback"), params["redirect_uri"])
        assertEquals(listOf("openid profile"), params["scope"])
        assertEquals(listOf("st-123"), params["state"])
        assertEquals(listOf("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"), params["code_challenge"])
        assertEquals(listOf("S256"), params["code_challenge_method"])
        assertEquals(listOf("n-456"), params["nonce"])
        assertEquals(listOf("https://api.example.com/mcp", "urn:uiam:orders"), params["resource"])
        assertEquals(listOf("acme"), params["tenant_code"])
        assertEquals(listOf("consent"), params["prompt"])
        assertEquals(listOf("alice@acme.com"), params["login_hint"])
        assertNull(params["extra_ignored"])
    }

    @Test
    fun `valid form-encoded POST authorize redirects 302 to portal authorize`() {
        Mockito.`when`(registeredClientRepository.findByClientId("spa-client")).thenReturn(validClient())

        val request = MockHttpServletRequest("POST", "/oidc/authorize").apply {
            contentType = "application/x-www-form-urlencoded;charset=UTF-8"
            addParameter("response_type", "code")
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://rp.example.com/callback")
            addParameter("scope", "openid")
            addParameter("state", "st-post")
            addParameter("code_challenge", "abc")
            addParameter("code_challenge_method", "S256")
        }
        val response = MockHttpServletResponse()
        val chain = Mockito.mock(FilterChain::class.java)

        newFilter().doFilter(request, response, chain)

        Mockito.verifyNoInteractions(chain)
        assertEquals(302, response.status)
        assertEquals("no-store", response.getHeader(HttpHeaders.CACHE_CONTROL))
        assertEquals("no-cache", response.getHeader(HttpHeaders.PRAGMA))
        assertTrue(response.getHeaders(HttpHeaders.SET_COOKIE).isEmpty())
        assertNull(request.getSession(false))

        val location = response.getHeader(HttpHeaders.LOCATION)!!
        assertTrue(location.startsWith("$portalBaseUrl/authorize?"))
        val params = parseQueryMulti(URI(location).rawQuery)
        assertEquals(listOf("st-post"), params["state"])
        assertEquals(listOf("spa-client"), params["client_id"])
    }

    @Test
    fun `non-authorize paths and non-form POST pass through to filter chain`() {
        val chain = MockFilterChain()
        val tokenReq = MockHttpServletRequest("POST", "/oidc/token")
        val tokenResp = MockHttpServletResponse()
        newFilter().doFilter(tokenReq, tokenResp, chain)
        assertNotNull(chain.request, "非 /oidc/authorize 请求必须透传给后续过滤器")

        val jsonPostChain = MockFilterChain()
        val jsonPostReq = MockHttpServletRequest("POST", "/oidc/authorize").apply {
            contentType = MediaType.APPLICATION_JSON_VALUE
        }
        newFilter().doFilter(jsonPostReq, MockHttpServletResponse(), jsonPostChain)
        assertNotNull(jsonPostChain.request, "非 form-encoded POST 不应由网关拦截")
    }

    @Test
    fun `invalid or unknown client_id returns 400 problem+json without redirecting`() {
        Mockito.`when`(registeredClientRepository.findByClientId("unknown")).thenReturn(null)

        val missingClientReq = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("redirect_uri", "https://rp.example.com/callback")
        }
        val missingResp = MockHttpServletResponse()
        newFilter().doFilter(missingClientReq, missingResp, MockFilterChain())

        assertEquals(400, missingResp.status)
        assertNull(missingResp.getHeader(HttpHeaders.LOCATION))
        assertTrue(missingResp.contentType?.contains("application/problem+json") == true)
        assertTrue(missingResp.getHeaders(HttpHeaders.SET_COOKIE).isEmpty())

        val unknownReq = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("client_id", "unknown")
            addParameter("redirect_uri", "https://rp.example.com/callback")
        }
        val unknownResp = MockHttpServletResponse()
        newFilter().doFilter(unknownReq, unknownResp, MockFilterChain())

        assertEquals(400, unknownResp.status)
        assertNull(unknownResp.getHeader(HttpHeaders.LOCATION))
        val body = objectMapper.readTree(unknownResp.contentAsString)
        assertEquals(400, body.get("status").asInt())
        assertEquals("invalid_parameter", body.get("code").asText())
    }

    @Test
    fun `suspended tenant returns 403 problem+json without redirecting`() {
        Mockito.`when`(registeredClientRepository.findByClientId("spa-client")).thenReturn(validClient(tenantId = 77L))
        Mockito.doThrow(TenantSuspendedException(77L)).`when`(tenantStatusGuard).requireActive(77L)

        val request = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://rp.example.com/callback")
            addParameter("response_type", "code")
            addParameter("scope", "openid")
            addParameter("code_challenge", "ch")
            addParameter("code_challenge_method", "S256")
        }
        val response = MockHttpServletResponse()

        newFilter().doFilter(request, response, MockFilterChain())

        assertEquals(403, response.status)
        assertNull(response.getHeader(HttpHeaders.LOCATION))
        val body = objectMapper.readTree(response.contentAsString)
        assertEquals("tenant_disabled", body.get("code").asText())
    }

    @Test
    fun `unregistered or missing redirect_uri returns 400 problem+json without redirecting`() {
        Mockito.`when`(registeredClientRepository.findByClientId("spa-client")).thenReturn(validClient())

        val request = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://evil.example.com/cb")
            addParameter("response_type", "code")
            addParameter("scope", "openid")
        }
        val response = MockHttpServletResponse()

        newFilter().doFilter(request, response, MockFilterChain())

        assertEquals(400, response.status)
        assertNull(response.getHeader(HttpHeaders.LOCATION))
        val body = objectMapper.readTree(response.contentAsString)
        assertEquals("invalid_parameter", body.get("code").asText())
    }

    @Test
    fun `phase 1 delegates to HandlerExceptionResolver via MvcExceptionDelegate when available`() {
        Mockito.`when`(registeredClientRepository.findByClientId("unknown")).thenReturn(null)
        var captured: Exception? = null
        val resolver = HandlerExceptionResolver { _, resp, _, ex ->
            captured = ex
            resp.status = 400
            ModelAndView()
        }
        val provider = object : ObjectProvider<HandlerExceptionResolver> {
            override fun getIfAvailable(): HandlerExceptionResolver = resolver
        }

        val request = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("client_id", "unknown")
        }
        val response = MockHttpServletResponse()
        newFilter(exceptionResolvers = provider).doFilter(request, response, MockFilterChain())

        assertEquals(400, response.status)
        assertTrue(captured is ProblemException)
        assertEquals("invalid_parameter", (captured as ProblemException).code)
    }

    @Test
    fun `valid client and redirect with missing PKCE redirects 302 to redirect_uri with invalid_request`() {
        Mockito.`when`(registeredClientRepository.findByClientId("spa-client"))
            .thenReturn(validClient(requireProofKey = true))

        val request = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("response_type", "code")
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://rp.example.com/callback")
            addParameter("scope", "openid")
            addParameter("state", "st-pkce")
        }
        val response = MockHttpServletResponse()
        newFilter().doFilter(request, response, MockFilterChain())

        assertEquals(302, response.status)
        val loc = response.getHeader(HttpHeaders.LOCATION)!!
        assertTrue(loc.startsWith("https://rp.example.com/callback?"))
        val params = parseQueryMulti(URI(loc).rawQuery)
        assertEquals(listOf("invalid_request"), params["error"])
        assertEquals(listOf("st-pkce"), params["state"])
        assertTrue(response.getHeaders(HttpHeaders.SET_COOKIE).isEmpty())
    }

    @Test
    fun `valid client and redirect with non-S256 PKCE redirects 302 with invalid_request`() {
        Mockito.`when`(registeredClientRepository.findByClientId("spa-client"))
            .thenReturn(validClient(requireProofKey = true))

        val request = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("response_type", "code")
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://rp.example.com/callback")
            addParameter("scope", "openid")
            addParameter("state", "st-plain")
            addParameter("code_challenge", "plain-challenge")
            addParameter("code_challenge_method", "plain")
        }
        val response = MockHttpServletResponse()
        newFilter().doFilter(request, response, MockFilterChain())

        assertEquals(302, response.status)
        val params = parseQueryMulti(URI(response.getHeader(HttpHeaders.LOCATION)!!).rawQuery)
        assertEquals(listOf("invalid_request"), params["error"])
        assertEquals(listOf("st-plain"), params["state"])
    }

    @Test
    fun `valid client and redirect with bad or empty scope redirects 302 to redirect_uri with invalid_scope`() {
        Mockito.`when`(registeredClientRepository.findByClientId("spa-client"))
            .thenReturn(validClient(redirectUris = setOf("https://rp.example.com/callback?app=1"), requireProofKey = false))

        val unknownScopeReq = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("response_type", "code")
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://rp.example.com/callback?app=1")
            addParameter("scope", "openid admin")
            addParameter("state", "st-scope")
        }
        val unknownScopeResp = MockHttpServletResponse()
        newFilter().doFilter(unknownScopeReq, unknownScopeResp, MockFilterChain())

        assertEquals(302, unknownScopeResp.status)
        val loc1 = unknownScopeResp.getHeader(HttpHeaders.LOCATION)!!
        assertTrue(loc1.startsWith("https://rp.example.com/callback?app=1&"))
        assertEquals(listOf("invalid_scope"), parseQueryMulti(URI(loc1).rawQuery)["error"])
        assertEquals(listOf("st-scope"), parseQueryMulti(URI(loc1).rawQuery)["state"])

        val emptyScopeReq = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("response_type", "code")
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://rp.example.com/callback?app=1")
            addParameter("scope", "   ")
            addParameter("state", "st-empty")
        }
        val emptyScopeResp = MockHttpServletResponse()
        newFilter().doFilter(emptyScopeReq, emptyScopeResp, MockFilterChain())

        assertEquals(302, emptyScopeResp.status)
        assertEquals(listOf("invalid_scope"), parseQueryMulti(URI(emptyScopeResp.getHeader(HttpHeaders.LOCATION)!!).rawQuery)["error"])
    }

    @Test
    fun `unsupported response_type or missing grant redirects 302 with unsupported_response_type`() {
        Mockito.`when`(registeredClientRepository.findByClientId("spa-client"))
            .thenReturn(validClient(requireProofKey = false))

        val badRtReq = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("response_type", "token")
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://rp.example.com/callback")
            addParameter("scope", "openid")
            addParameter("state", "st-rt")
        }
        val badRtResp = MockHttpServletResponse()
        newFilter().doFilter(badRtReq, badRtResp, MockFilterChain())

        assertEquals(302, badRtResp.status)
        assertEquals(listOf("unsupported_response_type"), parseQueryMulti(URI(badRtResp.getHeader(HttpHeaders.LOCATION)!!).rawQuery)["error"])

        Mockito.`when`(registeredClientRepository.findByClientId("m2m-client"))
            .thenReturn(
                validClient(
                    clientId = "m2m-client",
                    requireProofKey = false,
                    grantTypes = setOf(AuthorizationGrantType.CLIENT_CREDENTIALS),
                )
            )
        val noGrantReq = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("response_type", "code")
            addParameter("client_id", "m2m-client")
            addParameter("redirect_uri", "https://rp.example.com/callback")
            addParameter("scope", "openid")
            addParameter("state", "st-grant")
        }
        val noGrantResp = MockHttpServletResponse()
        newFilter().doFilter(noGrantReq, noGrantResp, MockFilterChain())

        assertEquals(302, noGrantResp.status)
        assertEquals(listOf("unsupported_response_type"), parseQueryMulti(URI(noGrantResp.getHeader(HttpHeaders.LOCATION)!!).rawQuery)["error"])
    }

    @Test
    fun `conflicting prompt with none and another value redirects 302 with invalid_request`() {
        Mockito.`when`(registeredClientRepository.findByClientId("spa-client"))
            .thenReturn(validClient(requireProofKey = false))

        val request = MockHttpServletRequest("GET", "/oidc/authorize").apply {
            addParameter("response_type", "code")
            addParameter("client_id", "spa-client")
            addParameter("redirect_uri", "https://rp.example.com/callback")
            addParameter("scope", "openid")
            addParameter("prompt", "none login")
            addParameter("state", "st-prompt")
        }
        val response = MockHttpServletResponse()
        newFilter().doFilter(request, response, MockFilterChain())

        assertEquals(302, response.status)
        val params = parseQueryMulti(URI(response.getHeader(HttpHeaders.LOCATION)!!).rawQuery)
        assertEquals(listOf("invalid_request"), params["error"])
        assertEquals(listOf("st-prompt"), params["state"])
        assertFalse(response.getHeader(HttpHeaders.LOCATION)!!.contains("auth.uiam.net"))
    }

    private fun parseQueryMulti(rawQuery: String?): Map<String, List<String>> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val result = linkedMapOf<String, MutableList<String>>()
        rawQuery.split("&").forEach { pair ->
            val idx = pair.indexOf('=')
            val key = if (idx >= 0) URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8) else URLDecoder.decode(pair, StandardCharsets.UTF_8)
            val value = if (idx >= 0) URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8) else ""
            result.getOrPut(key) { mutableListOf() }.add(value)
        }
        return result
    }
}
