package net.uiam.protocol.oidc.authentication

import jakarta.servlet.http.HttpServletRequest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * [OAuth2TokenExchangeAuthenticationConverter] 测试（P2-S3）。
 *
 * 验证 grant_type 路由与 RFC 8693 参数提取——这是 token-exchange 端点的入口契约。
 * provider 的完整流程需要 Spring context，留作集成测试。
 *
 * @author UIAM Team
 */
@DisplayName("OAuth2TokenExchangeAuthenticationConverter")
class OAuth2TokenExchangeAuthenticationConverterTest {

    private val converter = OAuth2TokenExchangeAuthenticationConverter()

    @BeforeEach
    fun resetContext() {
        SecurityContextHolder.clearContext()
    }

    @AfterEach
    fun cleanup() {
        SecurityContextHolder.clearContext()
    }

    private fun mockRequest(
        params: Map<String, String>,
        multiParams: Map<String, Array<String>> = emptyMap()
    ): HttpServletRequest {
        val request = Mockito.mock(HttpServletRequest::class.java)
        Mockito.`when`(request.getParameter(Mockito.anyString())).thenAnswer { invocation ->
            params[invocation.getArgument(0)] ?: null
        }
        Mockito.`when`(request.getParameterValues(Mockito.anyString())).thenAnswer { invocation ->
            // 与真实 Servlet 语义一致：同名单参数也会出现在 getParameterValues 里
            multiParams[invocation.getArgument(0)]
                ?: params[invocation.getArgument(0)]?.split(" ")?.toTypedArray()
        }
        return request
    }

    @Nested
    @DisplayName("grant_type 路由")
    inner class GrantTypeRouting {

        @Test
        fun `非 token-exchange grant_type 返回 null（让其他 converter 处理）`() {
            val request = mockRequest(mapOf("grant_type" to "password"))
            assertNull(converter.convert(request))
        }

        @Test
        fun `client_credentials grant_type 返回 null`() {
            val request = mockRequest(mapOf("grant_type" to "client_credentials"))
            assertNull(converter.convert(request))
        }

        @Test
        fun `无 grant_type 返回 null`() {
            val request = mockRequest(emptyMap())
            assertNull(converter.convert(request))
        }
    }

    @Nested
    @DisplayName("参数提取")
    inner class ParameterExtraction {

        @Test
        fun `完整 RFC 8693 请求 - 提取所有参数`() {
            val request = mockRequest(
                mapOf(
                    "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token" to "eyJhbGci...",
                    "subject_token_type" to "urn:ietf:params:oauth:token-type:access_token",
                    "actor_token" to "actor-jwt",
                    "actor_token_type" to "urn:ietf:params:oauth:token-type:access_token",
                    "requested_token_type" to "urn:ietf:params:oauth:token-type:access_token",
                    "scope" to "user.read user.write",
                    "audience" to "api.example.com"
                )
            )

            val result = converter.convert(request)

            assertTrue(result is OAuth2TokenExchangeAuthenticationToken, "应返回 token-exchange token")
            result as OAuth2TokenExchangeAuthenticationToken
            assertEquals("eyJhbGci...", result.subjectToken)
            assertEquals("urn:ietf:params:oauth:token-type:access_token", result.subjectTokenType)
            assertEquals("actor-jwt", result.actorToken)
            assertEquals("urn:ietf:params:oauth:token-type:access_token", result.requestedTokenType)
            assertEquals(setOf("user.read", "user.write"), result.scopes)
            assertEquals(setOf("api.example.com"), result.audience)
        }

        @Test
        fun `无 actor_token 的 impersonation 请求 - actorToken 为 null`() {
            val request = mockRequest(
                mapOf(
                    "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token" to "subject-jwt",
                    "subject_token_type" to "urn:ietf:params:oauth:token-type:access_token"
                )
            )

            val result = converter.convert(request) as OAuth2TokenExchangeAuthenticationToken
            assertEquals("subject-jwt", result.subjectToken)
            assertNull(result.actorToken)
            assertNull(result.scopes)
            assertNull(result.audience)
        }
    }

    @Nested
    @DisplayName("RFC 8707 resource 参数")
    inner class ResourceParamParsing {

        @Test
        fun `resource 参数（空格分隔）解析到 resources`() {
            val request = mockRequest(
                mapOf(
                    "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token" to "subject-jwt",
                    "subject_token_type" to "urn:ietf:params:oauth:token-type:access_token",
                    "resource" to "https://erp.example.com/mcp http://127.0.0.1:18381/mcp"
                )
            )

            val result = converter.convert(request) as OAuth2TokenExchangeAuthenticationToken
            assertEquals(
                setOf("https://erp.example.com/mcp", "http://127.0.0.1:18381/mcp"),
                result.resources
            )
        }

        @Test
        fun `同名 resource 参数可重复并全部收集`() {
            val request = mockRequest(
                mapOf(
                    "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token" to "subject-jwt",
                    "subject_token_type" to "urn:ietf:params:oauth:token-type:access_token"
                ),
                multiParams = mapOf(
                    "resource" to arrayOf("https://a.example.com/mcp", "https://b.example.com/mcp")
                )
            )

            val result = converter.convert(request) as OAuth2TokenExchangeAuthenticationToken
            assertEquals(
                setOf("https://a.example.com/mcp", "https://b.example.com/mcp"),
                result.resources
            )
        }

        @Test
        fun `无 resource 参数 - resources 为 null`() {
            val request = mockRequest(
                mapOf(
                    "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token" to "subject-jwt",
                    "subject_token_type" to "urn:ietf:params:oauth:token-type:access_token"
                )
            )

            val result = converter.convert(request) as OAuth2TokenExchangeAuthenticationToken
            assertNull(result.resources)
        }
    }

    @Nested
    @DisplayName("必填参数校验")
    inner class RequiredParams {

        @Test
        fun `缺 subject_token 抛 INVALID_REQUEST`() {
            val request = mockRequest(
                mapOf(
                    "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token_type" to "urn:ietf:params:oauth:token-type:access_token"
                )
            )
            assertThrows<OAuth2AuthenticationException> {
                converter.convert(request)
            }
        }

        @Test
        fun `缺 subject_token_type 抛 INVALID_REQUEST`() {
            val request = mockRequest(
                mapOf(
                    "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token" to "some-jwt"
                )
            )
            assertThrows<OAuth2AuthenticationException> {
                converter.convert(request)
            }
        }
    }
}
