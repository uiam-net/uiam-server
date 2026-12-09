package net.uiam.protocol.oidc.config

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.IApplicationService
import java.security.KeyPairGenerator
import java.time.OffsetDateTime
import java.util.Base64

class ApplicationJwkSourceAutoProvisionTest {

    @Test
    fun `should fallback to internal id when uuid app key lookup misses`() {
        val applicationService = mock(IApplicationService::class.java)
        val appKeyLookup = mock(AppKeyLookup::class.java)
        val applicationKeyService = mock(IApplicationKeyService::class.java)
        val source = ApplicationJwkSource(applicationService, appKeyLookup, applicationKeyService)

        val application = application(internalId = 1001L)
        val keyInfo = createKeyInfo()

        `when`(applicationService.listActiveApplications()).thenReturn(listOf(application))
        `when`(appKeyLookup.findActiveKey(1001L)).thenReturn(keyInfo)

        val jwkSet = source.getJwkSetByClientId("system-login-client")

        assertEquals(1, jwkSet.keys.size)
        assertEquals("kid-compat", jwkSet.keys.first().keyID)
    }

    @Test
    fun `should retry lookup after key is provisioned for app without active key`() {
        val applicationService = mock(IApplicationService::class.java)
        val appKeyLookup = mock(AppKeyLookup::class.java)
        val applicationKeyService = mock(IApplicationKeyService::class.java)
        val source = ApplicationJwkSource(applicationService, appKeyLookup, applicationKeyService)

        val application = application(internalId = 1001L)
        val keyInfo = createKeyInfo()

        `when`(applicationService.listActiveApplications()).thenReturn(listOf(application))
        `when`(applicationKeyService.ensureActiveKey(application.internalId!!)).thenReturn(
            net.uiam.authn.domain.resp.ApplicationKeyResp(
                id = "key-uuid-1",
                internalId = 1L,
                internalAppId = application.internalId,
                kid = keyInfo.kid,
                publicKey = keyInfo.publicKey,
                algorithm = keyInfo.algorithm,
                useStatus = "ACTIVE",
                priority = 100,
                keyType = "AUTO",
                rotationEnabled = true,
                rotationPeriodDays = 30,
                activatedAt = null,
                retiredAt = null,
                createdAt = null,
                updatedAt = null
            )
        )
        // 无可见密钥 → 自动开通后单次回查 ACTIVE key（2026-09-02 重写后契约）
        `when`(appKeyLookup.findActiveKey(1001L)).thenReturn(keyInfo)

        val jwkSet = source.getJwkSetByClientId("system-login-client")

        assertEquals(1, jwkSet.keys.size)
        assertEquals("kid-compat", jwkSet.keys.first().keyID)
        org.mockito.Mockito.verify(applicationKeyService).ensureActiveKey(1001L)
    }

    private fun application(internalId: Long): ApplicationResp = ApplicationResp(
        id = "019e0f1f-auto-provision-app",
        internalId = internalId,
        code = "system-login-client",
        name = "UIAM Login Client",
        description = null,
        appType = "WEB",
        protocol = "OIDC",
        clientId = "system-login-client",
        tenantId = "019e0f1f-tenant",
        internalTenantId = 2002L,
        redirectUris = emptyList(),
        grantTypes = listOf("password"),
        scopes = listOf("openid"),
        tokenEndpointAuthMethod = "client_secret_basic",
        status = "ACTIVE",
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null,
        approvalNotes = null,
        createdAt = OffsetDateTime.now(),
        updatedAt = OffsetDateTime.now()
    )

    private fun createKeyInfo(): AppKeyLookup.KeyInfo {
        val keyPair = KeyPairGenerator.getInstance("RSA").apply {
            initialize(2048)
        }.generateKeyPair()

        return AppKeyLookup.KeyInfo(
            kid = "kid-compat",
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
