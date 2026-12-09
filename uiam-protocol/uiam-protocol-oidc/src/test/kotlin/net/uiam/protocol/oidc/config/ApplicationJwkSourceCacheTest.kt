package net.uiam.protocol.oidc.config

import com.nimbusds.jose.jwk.JWKMatcher
import com.nimbusds.jose.jwk.JWKSelector
import com.nimbusds.jose.jwk.KeyType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.event.ApplicationJwksCacheEvictEvent
import net.uiam.authn.service.IApplicationKeyService
import net.uiam.authn.service.IApplicationService
import java.security.KeyPairGenerator
import java.time.OffsetDateTime
import java.util.Base64

/**
 * [ApplicationJwkSource] 进程内缓存与双 key 发布测试（integration-scenarios 008/077/088）。
 *
 * - 008/077：JWKS 取值按 appId 缓存（TTL 300s），轮换事件即时失效——
 *   不再每次 token 签发都查库；
 * - 088：轮换宽限窗口内 ACTIVE+PASSIVE 双 kid 并存，资源端按 kid 命中旧公钥。
 */
class ApplicationJwkSourceCacheTest {

    private val applicationService = mock(IApplicationService::class.java)
    private val appKeyLookup = mock(AppKeyLookup::class.java)
    private val applicationKeyService = mock(IApplicationKeyService::class.java)
    private val source = ApplicationJwkSource(applicationService, appKeyLookup, applicationKeyService)

    @Test
    fun `jwk set is cached per application until evicted`() {
        `when`(applicationService.getByCode("app-a")).thenReturn(application(internalId = 5L, code = "app-a"))
        `when`(appKeyLookup.findVisibleKeys(5L)).thenReturn(listOf(keyInfo("kid-active")))

        val first = source.getJwkSetByAppCode("app-a")
        val second = source.getJwkSetByAppCode("app-a")

        assertEquals(1, first.keys.size)
        assertEquals("kid-active", first.keys.first().keyID)
        assertSame(first, second)
        verify(appKeyLookup, times(1)).findVisibleKeys(5L)
    }

    @Test
    fun `empty key set is not cached so key loading retries on next lookup`() {
        // 应用行存在但密钥未生成 / 未播种：空集不落缓存（否则整个 TTL 300s 内 JWKS 一直为空，
        // 阻碍 ensureActiveKey 自愈后的即时可读）——两次取用都要穿透到密钥加载
        `when`(applicationService.getByCode("app-a")).thenReturn(application(internalId = 5L, code = "app-a"))
        `when`(appKeyLookup.findVisibleKeys(5L)).thenReturn(emptyList())
        `when`(appKeyLookup.findActiveKey(5L)).thenReturn(null)

        val first = source.getJwkSetByAppCode("app-a")
        val second = source.getJwkSetByAppCode("app-a")

        assertTrue(first.keys.isEmpty())
        assertTrue(second.keys.isEmpty())
        verify(appKeyLookup, times(2)).findVisibleKeys(5L)
    }

    @Test
    fun `evict event forces reload so new kid is served immediately`() {
        `when`(applicationService.getByCode("app-a")).thenReturn(application(internalId = 5L, code = "app-a"))
        // 第一次：单 ACTIVE；轮换后：新 ACTIVE + 旧 PASSIVE（宽限窗口双 kid）
        `when`(appKeyLookup.findVisibleKeys(5L)).thenReturn(
            listOf(keyInfo("kid-old-active")),
            listOf(keyInfo("kid-new-active"), keyInfo("kid-old-active"))
        )

        val before = source.getJwkSetByAppCode("app-a")
        assertEquals(1, before.keys.size)

        source.onEvict(ApplicationJwksCacheEvictEvent(appId = 5L, kid = "kid-new-active"))

        val after = source.getJwkSetByAppCode("app-a")
        assertEquals(2, after.keys.size)
        // 新 ACTIVE 在前（签名编码器取首个 RS256），旧 PASSIVE 在后供存量 token 验签
        assertEquals(listOf("kid-new-active", "kid-old-active"), after.keys.map { it.keyID })
        verify(appKeyLookup, times(2)).findVisibleKeys(5L)
    }

    @Test
    fun `evict for another app does not drop this app cache`() {
        `when`(applicationService.getByCode("app-a")).thenReturn(application(internalId = 5L, code = "app-a"))
        `when`(appKeyLookup.findVisibleKeys(5L)).thenReturn(listOf(keyInfo("kid-active")))

        source.getJwkSetByAppCode("app-a")
        source.onEvict(ApplicationJwksCacheEvictEvent(appId = 6L))
        source.getJwkSetByAppCode("app-a")

        verify(appKeyLookup, times(1)).findVisibleKeys(5L)
    }

    @Test
    fun `login client jwk set publishes dual kids and honors JWKSource selector`() {
        `when`(applicationService.getByCode("UIAM Login Client"))
            .thenReturn(application(internalId = 5L, code = "UIAM Login Client"))
        `when`(appKeyLookup.findVisibleKeys(5L)).thenReturn(
            listOf(keyInfo("kid-new-active"), keyInfo("kid-old-passive"))
        )

        val jwkSet = source.getLoginClientJwkSet()
        assertEquals(listOf("kid-new-active", "kid-old-passive"), jwkSet.keys.map { it.keyID })

        // JWKSource 契约：selector 按 RSA 过滤仍得到全量双 key
        val selected = source.get(
            JWKSelector(JWKMatcher.Builder().keyType(KeyType.RSA).build()),
            object : com.nimbusds.jose.proc.SecurityContext {}
        )
        assertEquals(2, selected.size)
        assertTrue(selected.all { it.algorithm!!.name == "RS256" })
    }

    private fun application(internalId: Long, code: String): ApplicationResp = ApplicationResp(
        id = "019e0f1f-jwks-cache-app",
        internalId = internalId,
        code = code,
        name = "App $code",
        description = null,
        appType = "WEB",
        protocol = "OIDC",
        clientId = "client-$code",
        tenantId = "019e0f1f-tenant",
        internalTenantId = 2002L,
        redirectUris = emptyList(),
        grantTypes = listOf("client_credentials"),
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
