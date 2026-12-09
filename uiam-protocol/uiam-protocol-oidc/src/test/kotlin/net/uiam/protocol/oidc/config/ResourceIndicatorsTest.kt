package net.uiam.protocol.oidc.config

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization

/**
 * RFC 8707 resource indicators 解析/规范化单测（S091×008）：
 *
 * - parse：RFC 8707 §7 口径——绝对 URI、无 fragment、scheme/host 小写、默认端口剥离、去重保序；
 *   非法值丢弃（fail-open 到 client_id，不阻断签发——aud 是资源端自证的受众标签）；
 * - fromAuthorization：优先读装饰器/provider hoist 的顶层属性，回退 authorize 存档的
 *   OAuth2AuthorizationRequest.additionalParameters（旧记录兜底）。
 */
class ResourceIndicatorsTest {

    @Test
    fun `规范化 绝对 https URI 原样保留且去重保序`() {
        val out = ResourceIndicators.parse(
            listOf(
                "https://mcp.example.com",
                "https://mcp.example.com",
                "https://api.example.com/v2"
            )
        )
        assertEquals(listOf("https://mcp.example.com", "https://api.example.com/v2"), out)
    }

    @Test
    fun `scheme 与 host 小写化 默认端口剥离`() {
        assertEquals(
            listOf("https://mcp.example.com/path"),
            ResourceIndicators.parse(listOf("HTTPS://MCP.Example.Com:443/path"))
        )
        assertEquals(
            listOf("http://mcp.local:8080/x"),
            ResourceIndicators.parse(listOf("http://mcp.local:8080/x"))
        )
    }

    @Test
    fun `urn 等 hostless 绝对 URI 合法（RFC 8707 任意 scheme）`() {
        assertEquals(listOf("urn:uiam:mcp"), ResourceIndicators.parse(listOf("urn:uiam:mcp")))
        assertEquals(listOf("urn:private:a"), ResourceIndicators.parse(listOf("URN:private:a")))
        assertTrue(ResourceIndicators.parse(listOf("uiam-mcp")).isEmpty(), "裸串非绝对 URI，拒绝")
    }

    @Test
    fun `fragment 相对 URI 与空值丢弃`() {
        assertTrue(ResourceIndicators.parse(listOf("https://a.example.com#frag")).isEmpty())
        assertTrue(ResourceIndicators.parse(listOf("/relative/only")).isEmpty())
        assertTrue(ResourceIndicators.parse(listOf("not a uri", "", "  ")).isEmpty())
        assertTrue(ResourceIndicators.parse(emptyList()).isEmpty())
    }

    private fun authorizationWith(request: OAuth2AuthorizationRequest?, attrs: Map<String, Any?> = emptyMap()): OAuth2Authorization {
        val builder = OAuth2Authorization.withRegisteredClient(
            org.springframework.security.oauth2.server.authorization.client.RegisteredClient
                .withId("id").clientId("dc-abc")
                .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost:1455/cb")
                .build()
        )
        builder.principalName("user-1")
        builder.authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.AUTHORIZATION_CODE)
        request?.let { builder.attribute(OAuth2AuthorizationRequest::class.java.name, it) }
        attrs.forEach { (k, v) -> v?.let { builder.attribute(k, it) } }
        return builder.build()
    }

    @Test
    fun `从 authorize 存档的 OAuth2AuthorizationRequest 提取 resource 参数`() {
        val request = OAuth2AuthorizationRequest.authorizationCode()
            .clientId("dc-abc")
            .state("s")
            .authorizationUri("https://iam.example.com/oidc/authorize")
            .redirectUri("http://localhost:1455/cb")
            .additionalParameters(mapOf("resource" to "https://mcp.example.com"))
            .build()

        assertEquals(
            listOf("https://mcp.example.com"),
            ResourceIndicators.fromAuthorization(authorizationWith(request))
        )
    }

    @Test
    fun `顶层 hoist 属性优先于存档请求`() {
        val request = OAuth2AuthorizationRequest.authorizationCode()
            .clientId("dc-abc")
            .state("s")
            .authorizationUri("https://iam.example.com/oidc/authorize")
            .redirectUri("http://localhost:1455/cb")
            .additionalParameters(mapOf("resource" to "https://stale.example.com"))
            .build()

        assertEquals(
            listOf("https://fresh.example.com"),
            ResourceIndicators.fromAuthorization(
                authorizationWith(request, mapOf(ResourceIndicators.ATTR_RESOURCE to listOf("https://fresh.example.com")))
            )
        )
    }

    @Test
    fun `password 授权仅有顶层属性时同样取值`() {
        assertEquals(
            listOf("https://mcp.example.com"),
            ResourceIndicators.fromAuthorization(
                authorizationWith(null, mapOf(ResourceIndicators.ATTR_RESOURCE to listOf("https://mcp.example.com")))
            )
        )
    }

    @Test
    fun `无 resource 痕迹时返回空（aud 保持 SAS 默认 client_id）`() {
        assertEquals(emptyList<String>(), ResourceIndicators.fromAuthorization(authorizationWith(null)))
        assertEquals(emptyList<String>(), ResourceIndicators.fromAuthorization(null))
    }
}
