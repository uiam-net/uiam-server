package net.uiam.agent.outbound.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.mockito.kotlin.any
import net.uiam.agent.outbound.client.OutboundOAuthHttpClient
import net.uiam.agent.outbound.client.OutboundOAuthTokenResponse
import net.uiam.agent.outbound.repository.OutboundGrantRepository
import net.uiam.agent.outbound.repository.OutboundProviderRecord
import net.uiam.agent.outbound.repository.OutboundProviderRepository
import net.uiam.agent.outbound.repository.OutboundToolAuthzRepository
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.core.service.security.SecretEncryptionService
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * [OutboundTokenVaultService] 3LO 回调基地址测试。
 *
 * `uiam.outbound.public-base-url` 配置了非空值时，authorize_url 的 redirect_uri
 * 与换票的 redirect_uri 均以它为基准（裁剪末尾斜杠与首尾空白）；未配置（空白）
 * 时回退 issuer-url，保持既有行为。
 */
class OutboundTokenVaultPublicBaseUrlTest {

    @Test
    fun `3LO authorize and callback use outboundPublicBaseUrl when configured`() {
        val fixture = Fixture(outboundPublicBaseUrl = "https://claw.example.com/")
        fixture.stubHappyPath()

        val start = fixture.service.startOAuthAuthorize(TENANT_ID, MEMBERSHIP_ID, PROVIDER_CODE)

        // 末尾斜杠必须被裁剪；authorize_url 的 redirect_uri 用配置的公网基地址
        val expectedCallback = "https://claw.example.com/v1/outbound-oauth/callback"
        assertTrue(start.authorizeUrl.contains(urlEncode(expectedCallback)))

        val state = start.authorizeUrl.substringAfter("state=").substringBefore("&")
        fixture.service.completeOAuthCallback("auth-code-1", state)

        assertEquals(expectedCallback, fixture.lastTokenForm?.get("redirect_uri"))
    }

    @Test
    fun `3LO authorize and callback fall back to issuerUrl when public base url is blank`() {
        val fixture = Fixture(outboundPublicBaseUrl = "")
        fixture.stubHappyPath()

        val start = fixture.service.startOAuthAuthorize(TENANT_ID, MEMBERSHIP_ID, PROVIDER_CODE)

        // public-base-url 空白 → 回退 issuer-url（既有行为）
        val expectedCallback = "$ISSUER_URL/v1/outbound-oauth/callback"
        assertTrue(start.authorizeUrl.contains(urlEncode(expectedCallback)))

        val state = start.authorizeUrl.substringAfter("state=").substringBefore("&")
        fixture.service.completeOAuthCallback("auth-code-1", state)

        assertEquals(expectedCallback, fixture.lastTokenForm?.get("redirect_uri"))
    }

    private fun urlEncode(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8)

    private class Fixture(outboundPublicBaseUrl: String) {

        val providerRepository = Mockito.mock(OutboundProviderRepository::class.java)
        val grantRepository = Mockito.mock(OutboundGrantRepository::class.java)
        val agentIdentityRepository = Mockito.mock(AgentIdentityRepository::class.java)
        val httpClient = Mockito.mock(OutboundOAuthHttpClient::class.java)
        val secretEncryptionService = Mockito.mock(SecretEncryptionService::class.java)

        // 真实 adminService（挂同一批 mock）：toGrantResp 是纯映射，非 open 方法不可 stub
        private val adminService = OutboundProviderAdminService(
            providerRepository,
            grantRepository,
            Mockito.mock(OutboundToolAuthzRepository::class.java),
            agentIdentityRepository,
            secretEncryptionService
        )

        private val stateStore = OutboundOAuthStateStore(null)

        val service = OutboundTokenVaultService(
            providerRepository = providerRepository,
            grantRepository = grantRepository,
            agentIdentityRepository = agentIdentityRepository,
            stateStore = stateStore,
            httpClient = httpClient,
            secretEncryptionService = secretEncryptionService,
            adminService = adminService,
            jwtEncoderProvider = null,
            issuerUrl = ISSUER_URL,
            outboundPublicBaseUrl = outboundPublicBaseUrl
        )

        /** 捕获换票请求表单（Kotlin 非空参数下 captor 不可用，沿用 DcrRegistrationServiceTest 的 thenAnswer 捕获模式） */
        var lastTokenForm: Map<String, String>? = null
            private set

        fun stubHappyPath() {
            val provider = provider()
            `when`(providerRepository.findByCode(TENANT_ID, PROVIDER_CODE)).thenReturn(provider)
            `when`(providerRepository.findById(PROVIDER_ID)).thenReturn(provider)
            `when`(httpClient.exchangeToken(any(), any())).thenAnswer { inv ->
                lastTokenForm = inv.getArgument(1)
                OutboundOAuthTokenResponse(accessToken = "at-1", tokenType = "Bearer")
            }
            `when`(secretEncryptionService.encrypt("at-1")).thenReturn("enc:v1:test")
        }

        private fun provider(): OutboundProviderRecord = OutboundProviderRecord(
            id = PROVIDER_ID,
            tenantId = TENANT_ID,
            code = PROVIDER_CODE,
            providerType = "OAUTH2_AUTH_CODE",
            status = 1,
            authorizationUrl = AUTHORIZATION_URL,
            tokenUrl = TOKEN_URL,
            clientId = "feishu-cid"
        )
    }

    companion object {
        private const val ISSUER_URL = "http://uiam:8081"
        private const val TENANT_ID = 1L
        private const val MEMBERSHIP_ID = 99L
        private const val PROVIDER_ID = 7L
        private const val PROVIDER_CODE = "feishu"
        private const val AUTHORIZATION_URL = "https://upstream.example.com/authorize"
        private const val TOKEN_URL = "https://upstream.example.com/token"
    }
}
