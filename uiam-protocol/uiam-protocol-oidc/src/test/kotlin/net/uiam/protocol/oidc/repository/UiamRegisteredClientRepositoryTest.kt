package net.uiam.protocol.oidc.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import net.uiam.db.tables.AuthnApplications
import net.uiam.protocol.oidc.config.OAuth2Properties
import java.time.LocalDateTime

/**
 * [UiamRegisteredClientRepository] unit tests.
 *
 * 锁定 M2M 接入主链路的两个关键行为（integration-scenarios 031 / 022）：
 * 1. grant_types 加载：显式 JSON 数组、NULL 按应用类型兜底——SERVICE 应用必须含
 *    client_credentials，否则 /oidc/token 的 client_credentials 请求会被 SAS 以
 *    unauthorized_client 拒绝；
 * 2. client_secret：明文行首读重哈希写回（DB 清明文），已编码行原样使用、不触发写。
 *
 * Uses jOOQ's in-memory [MockDataProvider]（同 authn 侧 repository 测试范式），
 * 零外部依赖。不覆盖真实方言语义（需 live DB）。
 */
class UiamRegisteredClientRepositoryTest {

    private val table = AuthnApplications.AUTHN_APPLICATIONS

    /** 记录全部执行语句；SELECT 返回预载行，其余返回 1 affected row。 */
    private class CapturingProvider : MockDataProvider {
        val statements = mutableListOf<Pair<String, List<Any?>>>()
        private var selectRows: List<Record> = emptyList()

        fun loadSelectRows(rows: List<Record>) {
            selectRows = rows
        }

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            statements += (ctx.sql().trim().lowercase() to ctx.bindings()?.toList().orEmpty())
            val sql = ctx.sql().trim().lowercase()
            return if (sql.startsWith("select")) {
                val result = DSL.using(SQLDialect.MYSQL).newResult(*AuthnApplications.AUTHN_APPLICATIONS.fields())
                selectRows.forEach { result.add(it) }
                arrayOf(MockResult(selectRows.size, result))
            } else {
                arrayOf(MockResult(1, null))
            }
        }
    }

    // 测试用低强度 encoder，只验证 {bcrypt} 前缀契约，不测哈希强度
    private val passwordEncoder = BCryptPasswordEncoder(4)

    private fun newRepo(
        provider: CapturingProvider,
        props: OAuth2Properties = OAuth2Properties()
    ): Pair<UiamRegisteredClientRepository, DSLContext> {
        val dsl = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        return UiamRegisteredClientRepository(dsl, passwordEncoder, props) to dsl
    }

    private fun appRecord(
        dsl: DSLContext,
        type: String = "MachineToMachine",
        grantTypesJson: String? = null,
        scopesJson: String? = null,
        secret: String? = "{bcrypt}" + "\$2a\$04\$alreadyencodedplaceholder",
        clientId: String = "demoapp-app",
        authMethod: String = "client_secret_basic",
        requireProofKey: Boolean? = null,
        requireConsent: Boolean? = null,
        redirectUrisJson: String? = null,
        postLogoutRedirectUrisJson: String? = null,
        customClientMetadataJson: String? = null,
        jwkSetJson: String? = null,
        reuseRefreshTokens: Boolean? = null
    ): Record {
        val t = AuthnApplications.AUTHN_APPLICATIONS
        val rec = dsl.newRecord(t)
        rec.set(t.ID, 42L)
        rec.set(t.UUID, "app-uuid-42")
        rec.set(t.TENANT_ID, 10L)
        rec.set(t.CLIENT_ID, clientId)
        rec.set(t.CLIENT_NAME, "示例应用")
        rec.set(t.NAME, "示例应用")
        rec.set(t.TYPE, type)
        rec.set(t.STATUS, 1.toShort())
        rec.set(t.AUTHENTICATION_METHOD, authMethod)
        rec.set(t.REQUIRE_PROOF_KEY, requireProofKey)
        rec.set(t.REQUIRE_CONSENT, requireConsent)
        rec.set(t.REDIRECT_URIS, redirectUrisJson)
        rec.set(t.POST_LOGOUT_REDIRECT_URIS, postLogoutRedirectUrisJson)
        rec.set(t.CUSTOM_CLIENT_METADATA, customClientMetadataJson)
        rec.set(t.JWK_SET, jwkSetJson)
        rec.set(t.REUSE_REFRESH_TOKENS, reuseRefreshTokens)
        rec.set(t.ALLOWED_GRANT_TYPES, grantTypesJson)
        rec.set(t.ALLOWED_SCOPES, scopesJson)
        rec.set(t.CLIENT_SECRET_ENCRYPTED, secret)
        rec.set(t.ACCESS_TOKEN_VALIDITY, 3600)
        rec.set(t.REFRESH_TOKEN_VALIDITY, 86400)
        rec.set(t.CREATED_AT, LocalDateTime.now())
        rec.set(t.DELETED_AT, null)
        return rec
    }

    // ------------------------------------------------------------------
    // post_logout_redirect_uris 加载（006：end_session 白名单）
    // ------------------------------------------------------------------

    @Test
    fun `post_logout_redirect_uris column maps to registered client`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(
            listOf(
                appRecord(
                    dsl,
                    type = "Traditional",
                    grantTypesJson = """["authorization_code","refresh_token"]""",
                    postLogoutRedirectUrisJson = """["https://rp.example.com/post-logout"]"""
                )
            )
        )

        val client = repo.findByClientId("demoapp-app")

        assertEquals(
            setOf("https://rp.example.com/post-logout"),
            client!!.postLogoutRedirectUris,
            "正式列的 post_logout_redirect_uris 必须进入 RegisteredClient"
        )
    }

    @Test
    fun `post_logout_redirect_uris falls back to custom_client_metadata for legacy rows`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(
            listOf(
                appRecord(
                    dsl,
                    type = "Traditional",
                    grantTypesJson = """["authorization_code","refresh_token"]""",
                    customClientMetadataJson =
                        """{"redirect_uris":["https://rp.example.com/cb"],"post_logout_redirect_uris":["https://fallback.example.com/post-logout"]}"""
                )
            )
        )

        val client = repo.findByClientId("demoapp-app")

        assertEquals(
            setOf("https://fallback.example.com/post-logout"),
            client!!.postLogoutRedirectUris,
            "历史行经 custom_client_metadata 回退（与 redirect_uris 同惯例）"
        )
    }

    @Test
    fun `missing post_logout_redirect_uris yields empty set`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(
            listOf(
                appRecord(dsl, grantTypesJson = """["client_credentials"]""")
            )
        )

        val client = repo.findByClientId("demoapp-app")

        assertTrue(
            client!!.postLogoutRedirectUris.isEmpty(),
            "两者皆空时空集合（SAS 校验器据此拒绝未注册的 post_logout_redirect_uri）"
        )
    }

    // ------------------------------------------------------------------
    // grant_types 加载（031 主链路）
    // ------------------------------------------------------------------

    @Test
    fun `SERVICE app with explicit client_credentials grant loads it`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(
            listOf(appRecord(dsl, grantTypesJson = """["client_credentials"]"""))
        )

        val client = repo.findByClientId("demoapp-app")

        assertNotNull(client)
        assertTrue(
            client!!.authorizationGrantTypes.contains(AuthorizationGrantType.CLIENT_CREDENTIALS),
            "显式配置的 client_credentials 必须出现在 grant 集合中"
        )
    }

    @Test
    fun `SERVICE app with null grant_types falls back to M2M defaults containing client_credentials`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(listOf(appRecord(dsl, grantTypesJson = null)))

        val client = repo.findByClientId("demoapp-app")

        assertNotNull(client)
        val grants = client!!.authorizationGrantTypes.map { it.value }
        assertTrue(
            grants.contains("client_credentials"),
            "NULL grant_types 的 M2M 应用兜底必须含 client_credentials（否则取 token 被 unauthorized_client 拒绝）: $grants"
        )
    }

    @Test
    fun `Traditional app with null grant_types falls back to interactive defaults without client_credentials`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(listOf(appRecord(dsl, type = "Traditional", grantTypesJson = null)))

        val client = repo.findByClientId("demoapp-app")

        assertNotNull(client)
        val grants = client!!.authorizationGrantTypes.map { it.value }
        assertFalse(
            grants.contains("client_credentials"),
            "交互式应用兜底不应含 client_credentials: $grants"
        )
        assertTrue(grants.contains("password") && grants.contains("authorization_code"))
    }

    // ------------------------------------------------------------------
    // client_secret 首读重哈希（022）
    // ------------------------------------------------------------------

    @Test
    fun `legacy plaintext secret is rehashed and written back on first read`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        val plaintext = "legacy-plaintext-secret"
        provider.loadSelectRows(listOf(appRecord(dsl, secret = plaintext)))

        val client = repo.findByClientId("demoapp-app")

        // 内存中返回编码值
        val returnedSecret = client!!.clientSecret
        assertNotNull(returnedSecret)
        assertTrue(
            returnedSecret!!.startsWith("{bcrypt}"),
            "明文行读取后必须以 {bcrypt} 编码值返回"
        )

        // DB 侧执行了一次重哈希写回，写回值非明文
        val update = provider.statements.filter { it.first.startsWith("update") }
        assertEquals(1, update.size, "expected exactly one rehash update, got ${provider.statements}")
        val writtenSecret = update.single().second.filterIsInstance<String>()
            .firstOrNull { it.startsWith("{bcrypt}") }
        assertNotNull(writtenSecret, "写回绑定参数必须包含 {bcrypt} 编码值")
        assertTrue(
            passwordEncoder.matches(plaintext, writtenSecret!!.removePrefix("{bcrypt}")),
            "写回的哈希必须能验证明文 secret"
        )
    }

    @Test
    fun `already-encoded secret triggers no rehash write`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        val encoded = "{bcrypt}" + passwordEncoder.encode("the-secret")
        provider.loadSelectRows(listOf(appRecord(dsl, secret = encoded)))

        val client = repo.findByClientId("demoapp-app")

        assertEquals(encoded, client!!.clientSecret)
        assertEquals(
            1,
            provider.statements.size,
            "已编码 secret 只应有一次 SELECT，不应触发写回: ${provider.statements}"
        )
    }

    // ------------------------------------------------------------------
    // 公共客户端（none 认证）与 per-client 设置（093/002）
    // ------------------------------------------------------------------

    @Test
    fun `public client with none auth maps to NONE method and forces PKCE`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(
            listOf(
                appRecord(
                    dsl,
                    type = "SPA",
                    authMethod = "none",
                    secret = "{bcrypt}" + passwordEncoder.encode("unused"),
                    grantTypesJson = """["authorization_code", "refresh_token"]""",
                    redirectUrisJson = """["http://localhost:3000/callback"]"""
                )
            )
        )

        val client = repo.findByClientId("demoapp-app")!!

        assertTrue(
            client.clientAuthenticationMethods.contains(
                org.springframework.security.oauth2.core.ClientAuthenticationMethod.NONE
            ),
            "none 认证方式必须映射为 ClientAuthenticationMethod.NONE"
        )
        assertTrue(client.clientSettings.isRequireProofKey(), "公共客户端必须强制 PKCE（列值兜底）")
        assertTrue(client.clientSettings.isRequireAuthorizationConsent(), "公共客户端默认需要 consent")
        assertFalse(client.tokenSettings.isReuseRefreshTokens(), "公共客户端 refresh token 必须一次一换")
    }

    @Test
    fun `confidential client reads requireProofKey and requireConsent from columns`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(
            listOf(
                appRecord(
                    dsl,
                    type = "Traditional",
                    grantTypesJson = """["authorization_code", "refresh_token"]""",
                    requireProofKey = true,
                    requireConsent = true
                )
            )
        )

        val client = repo.findByClientId("demoapp-app")!!

        assertTrue(client.clientSettings.isRequireProofKey(), "机密客户端按行列值启用 PKCE")
        assertTrue(client.clientSettings.isRequireAuthorizationConsent(), "consent 按行列值读取")
        // 005：默认轮换（此前硬编码复用——同一 refresh 可用到 TTL，与 /v1/refresh 一次性语义不一致）
        assertFalse(client.tokenSettings.isReuseRefreshTokens(), "机密客户端默认轮换（复用需显式置 reuse_refresh_tokens=true）")
    }

    @Test
    fun `private key jwt client pins jwk set into client settings`() {
        // 025：钉扎公钥随行加载——client_assertion 验签器从这里取公钥（库内钉扎，不出网）
        val pinnedJson = """{"keys":[{"kty":"RSA","kid":"k1","n":"xx","e":"AQAB"}]}"""
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(
            listOf(
                appRecord(
                    dsl,
                    authMethod = "private_key_jwt",
                    secret = null,
                    jwkSetJson = pinnedJson
                )
            )
        )

        val client = repo.findByClientId("demoapp-app")!!

        assertTrue(
            client.clientAuthenticationMethods.contains(
                org.springframework.security.oauth2.core.ClientAuthenticationMethod.PRIVATE_KEY_JWT
            ),
            "private_key_jwt 认证方式必须映射为 ClientAuthenticationMethod.PRIVATE_KEY_JWT"
        )
        assertEquals(
            pinnedJson,
            client.clientSettings.getSetting<String>(
                net.uiam.protocol.oidc.authentication.UiamJwtClientAssertionDecoderFactory.PINNED_JWK_SET
            ),
            "钉扎公钥 JWK Set 必须随行进入 clientSettings"
        )
    }

    @Test
    fun `non private key client does not pin jwk set`() {
        // 守卫：jwk_set 列有值但认证方式不是 private_key_jwt → 不进 clientSettings
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(
            listOf(
                appRecord(
                    dsl,
                    authMethod = "client_secret_basic",
                    jwkSetJson = """{"keys":[{"kty":"RSA","kid":"k1","n":"xx","e":"AQAB"}]}"""
                )
            )
        )

        val client = repo.findByClientId("demoapp-app")!!

        assertNull(
            client.clientSettings.getSetting<String>(
                net.uiam.protocol.oidc.authentication.UiamJwtClientAssertionDecoderFactory.PINNED_JWK_SET
            ),
            "非 private_key_jwt 客户端不携带钉扎公钥"
        )
    }

    @Test
    fun `reuse refresh tokens defaults to rotation and column opts in`() {
        // 005：默认 false = /oidc 通道也轮换（与 /v1/refresh 语义对齐）；列置 true 才复用。
        // CapturingProvider 对每个 SELECT 返回全部预载行，三种场景各用独立 provider
        val defaultProvider = CapturingProvider()
        val (defaultRepo, defaultDsl) = newRepo(defaultProvider)
        defaultProvider.loadSelectRows(listOf(appRecord(defaultDsl)))
        assertFalse(
            defaultRepo.findByClientId("demoapp-app")!!.tokenSettings.isReuseRefreshTokens(),
            "列 NULL → 默认轮换"
        )

        val legacyProvider = CapturingProvider()
        val (legacyRepo, legacyDsl) = newRepo(legacyProvider)
        legacyProvider.loadSelectRows(listOf(appRecord(legacyDsl, clientId = "legacy-app", reuseRefreshTokens = true)))
        assertTrue(
            legacyRepo.findByClientId("legacy-app")!!.tokenSettings.isReuseRefreshTokens(),
            "列值 true 显式复用"
        )

        val spaProvider = CapturingProvider()
        val (spaRepo, spaDsl) = newRepo(spaProvider)
        spaProvider.loadSelectRows(
            listOf(
                appRecord(spaDsl, clientId = "spa-app", type = "SPA", authMethod = "none",
                    reuseRefreshTokens = true)
            )
        )
        assertFalse(
            spaRepo.findByClientId("spa-app")!!.tokenSettings.isReuseRefreshTokens(),
            "公共客户端无论列值一律强制轮换"
        )
    }

    @Test
    fun `redirect uris column takes precedence over metadata`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)

        // 列值优先于 metadata
        provider.loadSelectRows(
            listOf(
                appRecord(
                    dsl,
                    type = "Traditional",
                    authMethod = "none",
                    grantTypesJson = """["authorization_code"]""",
                    redirectUrisJson = """["https://app.example.com/cb"]"""
                )
            )
        )
        val withColumn = repo.findByClientId("demoapp-app")!!
        assertEquals(setOf("https://app.example.com/cb"), withColumn.redirectUris)

    }

    @Test
    fun `device code grant loads and device code ttl is configured`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider)
        provider.loadSelectRows(
            listOf(
                appRecord(
                    dsl,
                    type = "Native",
                    authMethod = "none",
                    grantTypesJson = """["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"]"""
                )
            )
        )

        val client = repo.findByClientId("demoapp-app")!!

        assertTrue(
            client.authorizationGrantTypes.map { it.value }
                .contains("urn:ietf:params:oauth:grant-type:device_code"),
            "设备码 grant 必须从 allowed_grant_types 加载"
        )
        assertEquals(
            java.time.Duration.ofMinutes(10),
            client.tokenSettings.deviceCodeTimeToLive,
            "设备码 TTL 默认 10 分钟"
        )
    }

    // ------------------------------------------------------------------
    // P5：委托 TTL 上限 + PKCE 拓宽（spec §7 #5/#7）
    // ------------------------------------------------------------------

    @Test
    fun `token exchange client access token ttl is capped to delegation max`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider, OAuth2Properties(delegationMaxTtlSeconds = 900))
        provider.loadSelectRows(
            listOf(
                appRecord(
                    dsl,
                    grantTypesJson = """["client_credentials","urn:ietf:params:oauth:grant-type:token-exchange"]"""
                )
            )
        )

        val client = repo.findByClientId("demoapp-app")

        assertNotNull(client)
        assertEquals(900, client!!.tokenSettings.accessTokenTimeToLive!!.seconds)
    }

    @Test
    fun `non token exchange client keeps configured ttl`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider, OAuth2Properties(delegationMaxTtlSeconds = 900))
        provider.loadSelectRows(
            listOf(appRecord(dsl, grantTypesJson = """["authorization_code","refresh_token"]"""))
        )

        val client = repo.findByClientId("demoapp-app")

        assertNotNull(client)
        assertEquals(3600, client!!.tokenSettings.accessTokenTimeToLive!!.seconds)
    }

    @Test
    fun `force pkce property broadens proof key to confidential clients`() {
        val provider = CapturingProvider()
        val (repo, dsl) = newRepo(provider, OAuth2Properties(forcePkceAuthCode = true))
        provider.loadSelectRows(
            listOf(
                appRecord(
                    dsl,
                    type = "Web",
                    grantTypesJson = """["authorization_code","refresh_token"]""",
                    authMethod = "client_secret_basic",
                    requireProofKey = false
                )
            )
        )

        val client = repo.findByClientId("demoapp-app")

        assertNotNull(client)
        assertTrue(client!!.clientSettings.isRequireProofKey())
    }
}
