package net.uiam.protocol.oidc.config

import org.jooq.DSLContext
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm
import org.springframework.security.oauth2.jwt.JwsHeader
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext
import net.uiam.core.service.protectedresource.DynamicProtectedResource
import net.uiam.core.service.protectedresource.IDynamicProtectedResourceProvider
import net.uiam.core.service.protectedresource.ToolProviderResourcesChangedEvent

class ExternalMcpResourceServerTest {

    private fun registeredClient(clientId: String, trustLevel: String?): RegisteredClient =
        RegisteredClient.withId("rc-$clientId")
            .clientId(clientId)
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("http://127.0.0.1:49201/callback")
            .scope("openid")
            .scope("lexcorp:agent.chat")
            .scope("lexcorp:admin")
            .clientSettings(
                ClientSettings.builder()
                    .requireProofKey(true)
                    .apply {
                        if (trustLevel != null) {
                            setting(ClientTrustLevels.CLIENT_SETTING_KEY, trustLevel)
                        }
                    }
                    .build()
            )
            .build()

    private fun encodingContext(
        client: RegisteredClient,
        resources: List<String> = emptyList(),
        scopes: Set<String> = setOf("lexcorp:agent.chat", "lexcorp:admin")
    ): JwtEncodingContext {
        val principal = UsernamePasswordAuthenticationToken("alice", "N/A", emptyList()).apply {
            details = mapOf("user_id" to "1001", "tenant_id" to "1")
        }
        val authBuilder = OAuth2Authorization.withRegisteredClient(client)
            .principalName("alice")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
        if (resources.isNotEmpty()) {
            authBuilder.attribute(ResourceIndicators.ATTR_RESOURCE, resources)
        }
        return JwtEncodingContext.with(
            JwsHeader.with(SignatureAlgorithm.RS256),
            JwtClaimsSet.builder().subject("alice").claim("scope", scopes.sorted())
        )
            .registeredClient(client)
            .principal(principal)
            .authorization(authBuilder.build())
            .authorizedScopes(scopes)
            .tokenType(OAuth2TokenType.ACCESS_TOKEN)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .build()
    }

    @Test
    fun `DCR open client emits UNTRUSTED_DCR trust level, azp, and narrows scope to protected resource subset`() {
        val props = OAuth2Properties(
            protectedResources = listOf(
                ProtectedResourceProperties(
                    resource = "https://mcp.lexcorp.example.com",
                    allowedScopes = listOf("lexcorp:agent.chat", "lexcorp:kb.read"),
                    allowedClientTrustLevels = listOf("FIRST_PARTY_WEB", "EXTERNAL_MCP_CLIENT", "UNTRUSTED_DCR")
                )
            )
        )
        val registry = ProtectedResourceRegistry(props)
        val config = JwtTokenCustomizerConfig(mock(DSLContext::class.java), registry)
        val customizer = config.jwtTokenCustomizer()

        val client = registeredClient("dc-codex123", ClientTrustLevels.UNTRUSTED_DCR)
        val ctx = encodingContext(
            client = client,
            resources = listOf("https://mcp.lexcorp.example.com"),
            scopes = setOf("lexcorp:agent.chat", "lexcorp:admin")
        )

        customizer.customize(ctx)
        val claims = ctx.claims.build().claims
        assertEquals(listOf("https://mcp.lexcorp.example.com"), claims["aud"])
        assertEquals("dc-codex123", claims["azp"])
        assertEquals("UNTRUSTED_DCR", claims["client_trust_level"])
        assertEquals(listOf("lexcorp:agent.chat"), claims["scope"])
    }

    @Test
    fun `unregistered protected resource fails with RFC 8707 invalid_target when registry is configured`() {
        val props = OAuth2Properties(
            protectedResources = listOf(
                ProtectedResourceProperties(resource = "https://mcp.lexcorp.example.com")
            )
        )
        val config = JwtTokenCustomizerConfig(mock(DSLContext::class.java), ProtectedResourceRegistry(props))
        val customizer = config.jwtTokenCustomizer()

        val client = registeredClient("dc-codex456", ClientTrustLevels.UNTRUSTED_DCR)
        val ctx = encodingContext(client, resources = listOf("https://evil.example.com"))

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            customizer.customize(ctx)
        }
        assertEquals("invalid_target", ex.error.errorCode)
    }

    @Test
    fun `protected resource rejects disallowed client_trust_level with access_denied`() {
        val props = OAuth2Properties(
            protectedResources = listOf(
                ProtectedResourceProperties(
                    resource = "https://admin-mcp.lexcorp.example.com",
                    allowedClientTrustLevels = listOf("FIRST_PARTY_WEB", "VERIFIED_S2S")
                )
            )
        )
        val config = JwtTokenCustomizerConfig(mock(DSLContext::class.java), ProtectedResourceRegistry(props))
        val customizer = config.jwtTokenCustomizer()

        val client = registeredClient("dc-codex789", ClientTrustLevels.UNTRUSTED_DCR)
        val ctx = encodingContext(client, resources = listOf("https://admin-mcp.lexcorp.example.com"))

        val ex = assertThrows(OAuth2AuthenticationException::class.java) {
            customizer.customize(ctx)
        }
        assertEquals("access_denied", ex.error.errorCode)
    }

    @Test
    fun `client trust level derivation maps dynamic-open to UNTRUSTED_DCR and dynamic to EXTERNAL_MCP_CLIENT`() {
        assertEquals(ClientTrustLevels.UNTRUSTED_DCR, ClientTrustLevels.fromRegistrationSource("dynamic-open"))
        assertEquals(ClientTrustLevels.EXTERNAL_MCP_CLIENT, ClientTrustLevels.fromRegistrationSource("dynamic"))
        assertEquals(null, ClientTrustLevels.fromRegistrationSource("admin"))
        assertTrue(!ProtectedResourceRegistry(OAuth2Properties()).isEnforced())
    }

    // ================================ Task 6：动态受保护资源合并 ================================

    /** 可变 fake provider：UTIS v1 `agent_tool_providers` 端口的最小替身（测试内可改行集）。 */
    private class FakeDynamicResources :
        IDynamicProtectedResourceProvider {
        val rows = mutableListOf<DynamicProtectedResource>()
        var tenantId: Long = 1L

        override fun findEnabledResources(tenantId: Long): List<DynamicProtectedResource> =
            if (tenantId == this.tenantId) rows.toList() else emptyList()
    }

    /** 最小 ObjectProvider 替身（registry 只消费 stream()）。 */
    private fun objectProviderOf(
        provider: IDynamicProtectedResourceProvider
    ): org.springframework.beans.factory.ObjectProvider<IDynamicProtectedResourceProvider> =
        object : org.springframework.beans.factory.ObjectProvider<IDynamicProtectedResourceProvider> {
            override fun stream(): java.util.stream.Stream<IDynamicProtectedResourceProvider> =
                java.util.stream.Stream.of(provider)
        }

    @Test
    fun `dynamic tool provider resource is enforced without static config`() {
        val fake = FakeDynamicResources()
        fake.rows.add(
            DynamicProtectedResource(
                resource = "https://tools.example.com/acme",
                allowedClientTrustLevels = listOf("EXTERNAL_MCP_CLIENT", "VERIFIED_S2S"),
                allowedScopes = listOf("lexcorp:agent.chat"),
                requireDpop = false
            )
        )
        val registry = ProtectedResourceRegistry(
            OAuth2Properties(),
            objectProviderOf(fake)
        )
        assertTrue(registry.isEnforced(1L), "动态行存在时总闸必须开启")
        assertTrue(registry.findByResource("https://tools.example.com/acme", 1L) != null)

        // 登记命中：trust-level 校验通过 + scope 裁剪生效
        val eval = registry.evaluate(
            listOf("https://tools.example.com/acme"),
            setOf("lexcorp:agent.chat", "lexcorp:admin"),
            "EXTERNAL_MCP_CLIENT",
            1L
        )
        assertTrue(eval is ProtectedResourceEvaluation.Allowed, "登记命中的资源必须放行: $eval")
        eval as ProtectedResourceEvaluation.Allowed
        assertEquals(setOf("lexcorp:agent.chat"), eval.effectiveScopes, "动态行 scope 白名单必须裁剪")
        assertTrue(!eval.requireDpop)

        // 未登记 uri → invalid_target（动态行存在时仍强校验）
        val denied = registry.evaluate(
            listOf("https://evil.example.com"),
            setOf("lexcorp:agent.chat"),
            "EXTERNAL_MCP_CLIENT",
            1L
        )
        assertTrue(denied is ProtectedResourceEvaluation.Denied)
        assertEquals("invalid_target", (denied as ProtectedResourceEvaluation.Denied).errorCode)
    }

    @Test
    fun `empty resource request stays allowed when only dynamic rows exist`() {
        // Review Focus 4：静态配置为空 + 动态行存在时，不带 resource 的普通请求
        // （存量 SPA openid 登录）必须保持放行——动态行不得改写空资源请求的语义
        val fake = FakeDynamicResources()
        fake.rows.add(
            DynamicProtectedResource(
                resource = "https://tools.example.com/acme",
                allowedClientTrustLevels = emptyList(),
                allowedScopes = listOf("lexcorp:agent.chat"),
                requireDpop = false
            )
        )
        val registry = ProtectedResourceRegistry(OAuth2Properties(), objectProviderOf(fake))

        val eval = registry.evaluate(emptyList(), setOf("openid"), "FIRST_PARTY_WEB", 1L)
        assertTrue(eval is ProtectedResourceEvaluation.Allowed, "不带 resource 的请求必须保持放行: $eval")
        eval as ProtectedResourceEvaluation.Allowed
        assertTrue(eval.resources.isEmpty())
        assertEquals(null, eval.effectiveScopes, "空资源请求不得被动态行裁剪 scope")
        assertTrue(!eval.requireDpop)
    }

    @Test
    fun `change event evicts cached dynamic resources`() {
        val fake = FakeDynamicResources()
        fake.rows.add(
            DynamicProtectedResource(
                resource = "https://tools.example.com/acme",
                allowedClientTrustLevels = emptyList(),
                allowedScopes = emptyList(),
                requireDpop = false
            )
        )
        val registry = ProtectedResourceRegistry(OAuth2Properties(), objectProviderOf(fake))

        // 第一次读取（装入 60s 缓存）
        assertTrue(registry.findByResource("https://tools.example.com/acme", 1L) != null)
        assertTrue(registry.findByResource("https://tools.example.com/other", 1L) == null)

        // 提供方行变化（新资源登记 / 旧行下线）后发变更事件
        fake.rows.clear()
        fake.rows.add(
            DynamicProtectedResource(
                resource = "https://tools.example.com/other",
                allowedClientTrustLevels = emptyList(),
                allowedScopes = emptyList(),
                requireDpop = false
            )
        )
        registry.onToolProviderResourcesChanged(ToolProviderResourcesChangedEvent(1L))

        // 事件即失效：第二次读取必须拿到新值（而非 60s TTL 内的旧缓存）
        assertTrue(registry.findByResource("https://tools.example.com/acme", 1L) == null, "缓存必须被变更事件清空")
        assertTrue(registry.findByResource("https://tools.example.com/other", 1L) != null, "失效后必须读到新值")
    }
}
