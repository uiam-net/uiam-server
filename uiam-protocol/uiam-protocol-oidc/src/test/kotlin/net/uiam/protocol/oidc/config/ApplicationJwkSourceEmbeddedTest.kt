package net.uiam.protocol.oidc.config

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.IApplicationService
import net.uiam.core.config.EmbeddedModeProperties
import java.security.KeyPairGenerator
import java.time.OffsetDateTime
import java.util.Base64

/**
 * [ApplicationJwkSource] 登录客户端解析的嵌入式单租户与泛化回退测试。
 *
 * - 嵌入式模式（uiam.embedded.enabled=true）：不存在 system 租户，登录客户端
 *   密钥集直接按内置租户 `{tenantCode}-login-client` 的 client_id 解析，
 *   不得再查 "UIAM Login Client" / system-login-client；
 * - 常规模式：system-login-client 解析为空时，泛化回退到第一个激活的默认登录
 *   应用（isDefaultLogin=true 或 *-login-client），自定义部署不再拿到空密钥集。
 */
class ApplicationJwkSourceEmbeddedTest {

    @Test
    fun `embedded mode resolves default-login-client jwk without system tenant`() {
        val applicationService = mock(IApplicationService::class.java)
        val appKeyLookup = mock(AppKeyLookup::class.java)
        val applicationKeyService = mock(IApplicationKeyService::class.java)
        val source = ApplicationJwkSource(
            applicationService,
            appKeyLookup,
            applicationKeyService,
            EmbeddedModeProperties(enabled = true, tenantCode = "default")
        )

        val application = application(internalId = 100L, clientId = "default-login-client")
        `when`(applicationService.listActiveApplications()).thenReturn(listOf(application))
        `when`(appKeyLookup.findVisibleKeys(100L)).thenReturn(listOf(keyInfo("kid-embedded")))

        val jwkSet = source.getLoginClientJwkSet()

        assertEquals(1, jwkSet.keys.size)
        assertEquals("kid-embedded", jwkSet.keys.first().keyID)
        // 嵌入式模式无 system 租户：不得回退按 code 查 "UIAM Login Client"
        verify(applicationService, never()).getByCode("UIAM Login Client")
    }

    @Test
    fun `embedded disabled falls back to first default login app when system-login-client missing`() {
        val applicationService = mock(IApplicationService::class.java)
        val appKeyLookup = mock(AppKeyLookup::class.java)
        val applicationKeyService = mock(IApplicationKeyService::class.java)
        // 缺省构造 = 嵌入式关闭，保持常规多租户解析顺序
        val source = ApplicationJwkSource(applicationService, appKeyLookup, applicationKeyService)

        // "UIAM Login Client"（按 code）与 system-login-client（按 client_id）均未命中，
        // 仅有一个激活的 isDefaultLogin=true 应用持有密钥
        val fallbackApp = application(internalId = 200L, clientId = "acme-login-client", isDefaultLogin = true)
        `when`(applicationService.listActiveApplications()).thenReturn(listOf(fallbackApp))
        `when`(appKeyLookup.findVisibleKeys(200L)).thenReturn(listOf(keyInfo("kid-fallback")))

        val jwkSet = source.getLoginClientJwkSet()

        assertEquals(1, jwkSet.keys.size)
        assertEquals("kid-fallback", jwkSet.keys.first().keyID)
    }

    private fun application(
        internalId: Long,
        clientId: String,
        isDefaultLogin: Boolean = false
    ): ApplicationResp = ApplicationResp(
        id = "019e0f1f-embedded-jwks-app",
        internalId = internalId,
        code = clientId,
        name = "Login Client",
        description = null,
        appType = "WEB",
        protocol = "OIDC",
        clientId = clientId,
        tenantId = "019e0f1f-tenant",
        internalTenantId = 2002L,
        redirectUris = emptyList(),
        grantTypes = listOf("authorization_code"),
        scopes = listOf("openid"),
        tokenEndpointAuthMethod = "client_secret_basic",
        status = "ACTIVE",
        isDefaultLogin = isDefaultLogin,
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null,
        approvalNotes = null,
        createdAt = OffsetDateTime.now(),
        updatedAt = OffsetDateTime.now()
    )

    private fun keyInfo(kid: String): AppKeyLookup.KeyInfo {
        val keyPair = KeyPairGenerator.getInstance("RSA").apply {
            initialize(2048)
        }.generateKeyPair()

        return AppKeyLookup.KeyInfo(
            kid = kid,
            privateKey = toPem("PRIVATE KEY", keyPair.private.encoded),
            publicKey = toPem("PUBLIC KEY", keyPair.public.encoded),
            algorithm = "RS256"
        )
    }

    private fun toPem(type: String, encoded: ByteArray): String {
        val base64 = Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(encoded)
        return "-----BEGIN $type-----\n$base64\n-----END $type-----"
    }
}
