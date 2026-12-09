package net.uiam.protocol.oidc.dcr

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/**
 * RFC 7591 client metadata 校验单测（S091）：
 *
 * - 默认值口径：auth method=client_secret_basic（RFC 默认）、grants=[authorization_code, refresh_token]、
 *   scope 缺省=允许集全量；
 * - redirect_uris 放宽版 loopback 规则（Codex 回调是 http://localhost:<随机端口>/callback/<id>，
 *   codex#30460）：https 任意主机；http 仅 localhost/127.0.0.1/[::1]，端口/路径不限；
 * - 白名单外 auth method / grant / scope 一律 invalid_client_metadata（400）。
 */
class DcrMetadataValidatorTest {

    private val validator = DcrMetadataValidator()
    private val allowedScopes = setOf("openid", "profile", "email", "offline_access")

    private fun req(
        clientName: String? = null,
        redirectUris: List<String> = emptyList(),
        authMethod: String? = null,
        grantTypes: List<String> = emptyList(),
        scope: String? = null,
        applicationType: String? = null
    ) = DcrRegistrationReq(
        clientName = clientName,
        redirectUris = redirectUris,
        tokenEndpointAuthMethod = authMethod,
        grantTypes = grantTypes,
        scope = scope,
        applicationType = applicationType
    )

    @Test
    fun `全部缺省时按 RFC 默认值与允许集展开`() {
        val meta = validator.validate(req(), allowedScopes)

        assertEquals("client_secret_basic", meta.tokenEndpointAuthMethod)
        assertEquals(listOf("authorization_code", "refresh_token"), meta.grantTypes)
        assertEquals(allowedScopes, meta.scopes.toSet())
    }

    @Test
    fun `https 任意主机放行`() {
        val meta = validator.validate(
            req(redirectUris = listOf("https://demoapp.example.com/callback")),
            allowedScopes
        )
        assertEquals(listOf("https://demoapp.example.com/callback"), meta.redirectUris)
    }

    @Test
    fun `http 仅回环主机放行且端口路径不限`() {
        val uris = listOf(
            "http://localhost:1455/callback/abc",
            "http://127.0.0.1:9090/x",
            "http://[::1]:8080/cb"
        )
        val meta = validator.validate(req(redirectUris = uris), allowedScopes)
        assertEquals(uris, meta.redirectUris)
    }

    @Test
    fun `http 非回环主机拒绝为 invalid_redirect_uri`() {
        val ex = assertThrows<DcrMetadataException> {
            validator.validate(req(redirectUris = listOf("http://evil.example.com/cb")), allowedScopes)
        }
        assertEquals("invalid_redirect_uri", ex.error)
        assertTrue(ex.status.value() == 400)
    }

    @Test
    fun `非 http(s) scheme 与相对路径拒绝`() {
        assertThrows<DcrMetadataException> {
            validator.validate(req(redirectUris = listOf("ftp://example.com")), allowedScopes)
        }
        assertThrows<DcrMetadataException> {
            validator.validate(req(redirectUris = listOf("/relative/only")), allowedScopes)
        }
    }

    @Test
    fun `公共客户端（none）必须显式 redirect_uris`() {
        val ex = assertThrows<DcrMetadataException> {
            validator.validate(req(authMethod = "none"), allowedScopes)
        }
        assertEquals("invalid_client_metadata", ex.error)
    }

    @Test
    fun `白名单外认证方式拒绝`() {
        val ex = assertThrows<DcrMetadataException> {
            validator.validate(
                req(authMethod = "private_key_jwt", redirectUris = listOf("https://a.example.com/cb")),
                allowedScopes
            )
        }
        assertEquals("invalid_client_metadata", ex.error)
    }

    @Test
    fun `白名单外 grant 拒绝且仅 refresh_token 也拒绝`() {
        assertThrows<DcrMetadataException> {
            validator.validate(
                req(grantTypes = listOf("authorization_code", "client_credentials")),
                allowedScopes
            )
        }
        val ex = assertThrows<DcrMetadataException> {
            validator.validate(req(grantTypes = listOf("refresh_token")), allowedScopes)
        }
        assertEquals("invalid_client_metadata", ex.error)
    }

    @Test
    fun `scope 越界拒绝 缺省取允许集`() {
        val ex = assertThrows<DcrMetadataException> {
            validator.validate(req(scope = "openid crm.read"), allowedScopes)
        }
        assertEquals("invalid_client_metadata", ex.error)

        val meta = validator.validate(req(scope = "openid profile"), allowedScopes)
        assertEquals(listOf("openid", "profile"), meta.scopes)
    }

    @Test
    fun `client_name 超长拒绝`() {
        assertThrows<DcrMetadataException> {
            validator.validate(req(clientName = "x".repeat(201)), allowedScopes)
        }
    }
}
