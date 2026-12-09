package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationUpdateReq
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IOAuth2TokenService
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService

/**
 * 应用公钥 JWK Set 管理与 private_key_jwt 切换守卫（integration-scenarios 025）：
 * 上传只收公钥材料；切到 private_key_jwt 必须先登记公钥且清除对称 secret；
 * 创建 private_key_jwt 应用不签发 secret；删除 kid 保留轮换收尾能力。
 */
class ApplicationJwksAdminTest {

    private val applicationStore = mock(ApplicationRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val oAuth2TokenService = mock(IOAuth2TokenService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)
    private val revocationService = mock(ISubjectTokenRevocationService::class.java)

    private lateinit var service: ApplicationAdminServiceImpl

    @BeforeEach
    fun setUp() {
        service = ApplicationAdminServiceImpl(
            applicationStore = applicationStore,
            eventPublisher = eventPublisher,
            oAuth2TokenService = oAuth2TokenService,
            membershipRepository = membershipRepository,
            tenantService = tenantService,
            passwordEncoder = BCryptPasswordEncoder(4),
            subjectTokenRevocationService = revocationService
        )
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)
    }

    private fun rsaJwk(kid: String, extra: Map<String, String> = emptyMap()): Map<String, String> =
        mapOf("kty" to "RSA", "kid" to kid, "n" to "0vx7agoebGcQ", "e" to "AQAB") + extra

    private fun pkApp(
        authMethod: String = "private_key_jwt",
        jwkSet: String? = """{"keys":[{"kty":"RSA","kid":"k1","n":"0vx7agoebGcQ","e":"AQAB"}]}""",
        secret: String? = null
    ): ApplicationEntity = ApplicationEntity(
        id = 42L, uuid = "app-uuid", tenantId = 10L,
        clientId = "demoapp", name = "示例应用",
        authenticationMethod = authMethod, jwkSet = jwkSet, secret = secret
    )

    private fun stubFind(entity: ApplicationEntity?) {
        `when`(applicationStore.findAppByUuidOrId(any(String::class.java) ?: "")).thenReturn(entity)
    }

    private fun updateReq(method: String?) = ApplicationUpdateReq(
        name = "示例应用", description = null, appType = null,
        redirectUris = emptyList(), grantTypes = emptyList(), scopes = emptyList(),
        tokenEndpointAuthMethod = method, isDefaultLogin = null,
        logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null
    )

    private fun createReq(method: String) = ApplicationCreateReq(
        code = "demoapp", name = "示例应用", description = null,
        appType = "SERVICE", grantTypes = emptyList(), scopes = emptyList(),
        redirectUris = emptyList(), tokenEndpointAuthMethod = method,
        logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null
    )

    @Test
    fun `upload stores canonical jwk set json and returns kids`() {
        stubFind(pkApp())

        val kids = service.uploadJwks("app-uuid", listOf(rsaJwk("k1"), rsaJwk("k2")))

        assertEquals(listOf("k1", "k2"), kids)
        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).updateApp(captor.capture() ?: ApplicationEntity())
        val stored = captor.value!!.jwkSet!!
        assertTrue(stored.contains("\"k1\"") && stored.contains("\"k2\""), "落库 JSON 需含两个 kid")
    }

    @Test
    fun `upload rejects private key material`() {
        stubFind(pkApp())

        val ex = assertThrows<RuntimeException> {
            service.uploadJwks("app-uuid", listOf(rsaJwk("k1", extra = mapOf("d" to "private"))))
        }
        assertTrue(ex.message!!.contains("私钥"), "私钥材料必须拒绝: ${ex.message}")
    }

    @Test
    fun `upload rejects empty set, oct kty and missing kid`() {
        stubFind(pkApp())

        assertThrows<RuntimeException> { service.uploadJwks("app-uuid", emptyList()) }
            .let { assertTrue(it.message!!.contains("不能为空")) }

        assertThrows<RuntimeException> {
            service.uploadJwks("app-uuid", listOf(mapOf("kty" to "oct", "kid" to "k", "k" to "symmetric")))
        }.let { assertTrue(it.message!!.contains("RSA/EC")) }

        assertThrows<RuntimeException> { service.uploadJwks("app-uuid", listOf(rsaJwk(""))) }
            .let { assertTrue(it.message!!.contains("kid")) }
    }

    @Test
    fun `switching to private key jwt requires registered jwk set and clears secret`() {
        stubFind(pkApp(authMethod = "client_secret_basic", jwkSet = null, secret = "{bcrypt}old"))

        val ex = assertThrows<RuntimeException> {
            service.updateApplication("app-uuid", updateReq("private_key_jwt"))
        }
        assertTrue(ex.message!!.contains("JWK Set"), "未登记公钥不得切换: ${ex.message}")

        // 登记公钥后可切换，且对称 secret 被清除
        stubFind(pkApp(authMethod = "client_secret_basic", secret = "{bcrypt}old"))
        val resp = service.updateApplication("app-uuid", updateReq("private_key_jwt"))!!
        assertEquals("private_key_jwt", resp.tokenEndpointAuthMethod)
        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).updateApp(captor.capture() ?: ApplicationEntity())
        assertNull(captor.value!!.secret, "切到 private_key_jwt 后对称 secret 必须清除（多余攻击面）")
        assertEquals(listOf("k1"), resp.jwksKids)
    }

    @Test
    fun `switching away from private key jwt requires a usable secret`() {
        // 无 secret 的 private_key_jwt 应用切回 secret 认证 → 拒绝（否则应用无法认证）
        stubFind(pkApp(secret = null))
        val ex = assertThrows<RuntimeException> {
            service.updateApplication("app-uuid", updateReq("client_secret_basic"))
        }
        assertTrue(ex.message!!.contains("reset-secret"), "需引导先生成 secret: ${ex.message}")

        // 已有 secret（曾用 secret 认证的老应用）→ 允许切回
        stubFind(pkApp(secret = "{bcrypt}kept"))
        service.updateApplication("app-uuid", updateReq("client_secret_basic"))
    }

    @Test
    fun `creating private key jwt app issues no secret`() {
        `when`(applicationStore.insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)

        val resp = service.createApplication("10", createReq("private_key_jwt"))

        assertNull(resp.clientSecret, "private_key_jwt 应用不签发对称 secret")
        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        assertNull(captor.value!!.secret, "落库 secret 必须为 null")
    }

    @Test
    fun `delete single kid keeps rotation tail and last kid is protected`() {
        stubFind(pkApp(jwkSet = """{"keys":[{"kty":"RSA","kid":"k1","n":"x","e":"AQAB"},{"kty":"RSA","kid":"k2","n":"x","e":"AQAB"}]}"""))

        val remaining = service.deleteJwk("app-uuid", "k1")

        assertEquals(listOf("k2"), remaining)

        // 只剩一个公钥时删除 → 拒绝（应用将无法认证）
        stubFind(pkApp(jwkSet = """{"keys":[{"kty":"RSA","kid":"k2","n":"x","e":"AQAB"}]}"""))
        val ex = assertThrows<RuntimeException> { service.deleteJwk("app-uuid", "k2") }
        assertTrue(ex.message!!.contains("保留"), "最后一个公钥受保护: ${ex.message}")
    }

    @Test
    fun `get jwks returns stored public keys`() {
        stubFind(pkApp())

        val keys = service.getJwks("app-uuid")

        assertEquals(1, keys.size)
        assertEquals("k1", keys[0]["kid"])
    }
}
