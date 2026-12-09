package net.uiam.protocol.oidc.authentication

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.security.authentication.TestingAuthenticationToken
import org.springframework.security.core.Authentication
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2AuthenticationException
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import net.uiam.protocol.oidc.repository.ApplicationSecretReader

/**
 * 多候选 client_secret 认证（integration-scenarios 023）：
 * ACTIVE 未命中继续比对 GRACE 候选（双密钥窗口内旧 secret 可认证）；
 * 全部未命中 invalid_client；吊销/过期的 GRACE 行不参与匹配。
 */
class UiamClientSecretAuthenticationProviderTest {

    private class CapturingProvider : MockDataProvider {
        val statements = mutableListOf<String>()
        var appIdRow: Long? = null
        var graceHashes: List<String> = emptyList()
        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().trim().lowercase()
            statements += sql
            val dsl = DSL.using(SQLDialect.MYSQL)
            return if (!sql.startsWith("select")) {
                arrayOf(MockResult(1, null))
            } else if (sql.contains("authn_application_secrets")) {
                // GRACE 哈希查询：带表结构返回预载哈希行
                val result = dsl.newResult(*net.uiam.db.tables.AuthnApplicationSecrets.AUTHN_APPLICATION_SECRETS.fields())
                graceHashes.forEach { hash ->
                    val rec = dsl.newRecord(net.uiam.db.tables.AuthnApplicationSecrets.AUTHN_APPLICATION_SECRETS)
                    rec.set(net.uiam.db.tables.AuthnApplicationSecrets.AUTHN_APPLICATION_SECRETS.SECRET_HASH, hash)
                    result.add(rec)
                }
                arrayOf(MockResult(graceHashes.size, result))
            } else {
                // 应用 ID 查询
                val result = dsl.newResult(*net.uiam.db.tables.AuthnApplications.AUTHN_APPLICATIONS.fields())
                appIdRow?.let { id ->
                    val rec = dsl.newRecord(net.uiam.db.tables.AuthnApplications.AUTHN_APPLICATIONS)
                    rec.set(net.uiam.db.tables.AuthnApplications.AUTHN_APPLICATIONS.ID, id)
                    result.add(rec)
                }
                arrayOf(MockResult(if (appIdRow != null) 1 else 0, result))
            }
        }
    }

    private val registeredClientRepository = mock(RegisteredClientRepository::class.java)
    private val passwordEncoder = BCryptPasswordEncoder(4)

    private val provider = CapturingProvider()
    private lateinit var secretReader: ApplicationSecretReader
    private lateinit var authProvider: UiamClientSecretAuthenticationProvider

    private val activeSecret = "cs-new-active-secret"
    private val graceSecret = "cs-old-grace-secret"
    private val graceHash = "{bcrypt}" + BCryptPasswordEncoder(4).encode(graceSecret)

    private lateinit var client: RegisteredClient

    @BeforeEach
    fun setUp() {
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        secretReader = ApplicationSecretReader(dsl)
        authProvider = UiamClientSecretAuthenticationProvider(registeredClientRepository, secretReader)

        client = RegisteredClient.withId("42")
            .clientId("demoapp")
            .clientSecret("{bcrypt}" + passwordEncoder.encode(activeSecret))
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.CLIENT_CREDENTIALS)
            .redirectUri("http://localhost:8081/authorized")
            .clientSettings(ClientSettings.builder().build())
            .build()
        `when`(registeredClientRepository.findByClientId("demoapp")).thenReturn(client)
    }

    private fun token(rawSecret: String): Authentication =
        OAuth2ClientAuthenticationToken(
            "demoapp",
            ClientAuthenticationMethod.CLIENT_SECRET_POST,
            rawSecret,
            emptyMap()
        )

    @Test
    fun `active secret authenticates without touching grace path`() {
        provider.appIdRow = 42L
        provider.graceHashes = emptyList()

        val result = authProvider.authenticate(token(activeSecret)) as OAuth2ClientAuthenticationToken

        assertTrue(result.isAuthenticated)
        assertEquals("demoapp", (result.registeredClient as RegisteredClient).clientId)
    }

    @Test
    fun `grace secret authenticates during rotation window`() {
        provider.appIdRow = 42L
        provider.graceHashes = listOf(graceHash)

        // reader 隔离诊断：mock 必须把 GRACE 哈希喂给 reader
        val hashes = secretReader.findGraceSecretHashes("demoapp")
        assertEquals(listOf(graceHash), hashes, "reader mock 未按预期返回 GRACE 哈希")

        val auth = authProvider.authenticate(token(graceSecret)) as OAuth2ClientAuthenticationToken

        assertTrue(
            provider.statements.size >= 2,
            "应发出 app 查询 + GRACE 查询两条 SELECT: ${provider.statements}"
        )
        assertTrue(auth.isAuthenticated, "宽限窗口内旧 secret 必须可认证")
        // last_used_at 回写（UPDATE 语句发出）
        assertTrue(provider.statements.any { it.startsWith("update") && it.contains("last_used_at") })
    }

    @Test
    fun `wrong secret yields invalid_client`() {
        provider.appIdRow = 42L
        provider.graceHashes = emptyList()

        assertThrows(OAuth2AuthenticationException::class.java) {
            authProvider.authenticate(token("cs-wrong"))
        }
    }

    @Test
    fun `none-method client is delegated back to sas chain`() {
        val publicClient = RegisteredClient.withId("43")
            .clientId("spa")
            .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
            .authorizationGrantType(org.springframework.security.oauth2.core.AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("http://localhost:3000/cb")
            .clientSettings(ClientSettings.builder().requireProofKey(true).build())
            .build()
        `when`(registeredClientRepository.findByClientId("spa")).thenReturn(publicClient)

        val noneToken = OAuth2ClientAuthenticationToken(
            "spa", ClientAuthenticationMethod.NONE, null, emptyMap()
        )
        // non-secret method → 本 provider 返回 null（交回 SAS 链下一个 provider）
        val r = authProvider.authenticate(noneToken)
        assertEquals(null, r, "非 secret 认证方式交回 SAS 默认链")
        assertTrue(provider.statements.isEmpty(), "未触达 GRACE 查询")
    }
}
