package net.uiam.protocol.oidc.config

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient

/**
 * resource indicators 解析兜底（UTIS v1 验收 follow-up A）：
 *
 * authorize/password 通道的资源指示符从授权记录读取（[ResourceIndicators.fromAuthorization]）；
 * token-exchange 无授权记录，provider 把解析后的 `resource` 参数放进
 * principal details["resource_indicators"]，此处兜底消费——授权记录优先，两者皆缺 → 空表
 * （SAS 默认 aud=client_id，存量行为零破坏）。
 */
class JwtTokenCustomizerResourceIndicatorsTest {

    private fun detailsAuth(details: Map<String, Any>): UsernamePasswordAuthenticationToken =
        UsernamePasswordAuthenticationToken("user", null).apply {
            this.details = details
        }

    private fun authorizationWithResources(resources: List<String>): OAuth2Authorization =
        OAuth2Authorization.withRegisteredClient(
            RegisteredClient.withId("id-1")
                .clientId("client-1")
                .clientSecret("secret-1")
                .authorizationGrantType(AuthorizationGrantType("password"))
                .build()
        )
            .principalName("user")
            .authorizationGrantType(AuthorizationGrantType("password"))
            .attribute(ResourceIndicators.ATTR_RESOURCE, resources)
            .build()

    @Test
    fun `token-exchange 无授权记录 - 从 principal details 兜底解析`() {
        assertEquals(
            listOf("http://127.0.0.1:18381/mcp"),
            JwtTokenCustomizerConfig.resolveResourceIndicators(
                null,
                detailsAuth(mapOf("resource_indicators" to listOf("http://127.0.0.1:18381/mcp")))
            )
        )
    }

    @Test
    fun `授权记录 hoist 属性优先于 details`() {
        assertEquals(
            listOf("https://static.example.com"),
            JwtTokenCustomizerConfig.resolveResourceIndicators(
                authorizationWithResources(listOf("https://static.example.com")),
                detailsAuth(mapOf("resource_indicators" to listOf("http://127.0.0.1:18381/mcp")))
            )
        )
    }

    @Test
    fun `两者皆缺 - 空表（SAS 默认 aud）`() {
        assertEquals(
            emptyList<String>(),
            JwtTokenCustomizerConfig.resolveResourceIndicators(null, detailsAuth(emptyMap()))
        )
        assertEquals(emptyList<String>(), JwtTokenCustomizerConfig.resolveResourceIndicators(null, "raw-principal"))
    }
}
