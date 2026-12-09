package net.uiam.authn.service.impl

import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.mockito.Mockito.`when`
import org.springframework.security.oauth2.jwt.Jwt
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.repository.ApplicationRepository
import java.time.Instant
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * [TokenExchangeServiceImpl] 测试（P2 Token Exchange 服务层）。
 *
 * 覆盖核心权限决策逻辑：
 * - grant type / scope 校验
 * - 权限交集（delegation）vs 全继承（impersonation）
 * - maxPermissionLevel 上限裁剪
 * - 客户端未授权拒绝
 *
 * 使用原生 Mockito（authn-biz 不引入 mockito-kotlin）。
 *
 * @author UIAM Team
 */
@DisplayName("TokenExchangeServiceImpl - 权限决策")
class TokenExchangeServiceImplTest {

    private val applicationRepository: ApplicationRepository = Mockito.mock(ApplicationRepository::class.java)
    private val service = TokenExchangeServiceImpl(applicationRepository)

    private fun mockApp(
        clientId: String = "supplier_a_service",
        allowedGrantTypes: String? = """["client_credentials","urn:ietf:params:oauth:grant-type:token-exchange"]""",
        allowedScopes: String? = """["user.read","user.write"]""",
        maxPermissionLevel: String? = "tenant_user"
    ): ApplicationEntity = ApplicationEntity(
        clientId = clientId,
        allowedGrantTypes = allowedGrantTypes,
        allowedScopes = allowedScopes,
        maxPermissionLevel = maxPermissionLevel
    )

    private fun mockJwt(
        subject: String = "user-123",
        permissions: List<String> = listOf("user.read", "user.write", "user.delete"),
        tenantId: String = "1"
    ): Jwt = Jwt.withTokenValue("mock-subject-token")
        .header("alg", "RS256")
        .subject(subject)
        .claim("user_id", subject)
        .claim("tenant_id", tenantId)
        .claim("permissions", permissions)
        .issuedAt(Instant.now())
        .expiresAt(Instant.now().plusSeconds(3600))
        .build()

    @BeforeEach
    fun resetMocks() {
        Mockito.reset(applicationRepository)
    }

    @Nested
    @DisplayName("isGrantTypeAllowed")
    inner class GrantTypeCheck {

        @Test
        fun `客户端 allowedGrantTypes 含 token-exchange 时允许`() {
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(mockApp(clientId = "svc"))
            assertTrue(service.isGrantTypeAllowed("svc", "urn:ietf:params:oauth:grant-type:token-exchange"))
        }

        @Test
        fun `客户端 allowedGrantTypes 不含 token-exchange 时拒绝`() {
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(
                mockApp(clientId = "svc", allowedGrantTypes = """["client_credentials"]""")
            )
            assertFalse(service.isGrantTypeAllowed("svc", "urn:ietf:params:oauth:grant-type:token-exchange"))
        }

        @Test
        fun `客户端不存在时拒绝`() {
            `when`(applicationRepository.findAppByClientId("unknown")).thenReturn(null)
            assertFalse(service.isGrantTypeAllowed("unknown", "urn:ietf:params:oauth:grant-type:token-exchange"))
        }
    }

    @Nested
    @DisplayName("isScopeAllowed")
    inner class ScopeCheck {

        @Test
        fun `scope 在 allowedScopes 内时允许`() {
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(mockApp(clientId = "svc"))
            assertTrue(service.isScopeAllowed("svc", "user.read"))
        }

        @Test
        fun `scope 不在 allowedScopes 内时拒绝`() {
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(mockApp(clientId = "svc"))
            assertFalse(service.isScopeAllowed("svc", "admin.delete"))
        }

        @Test
        fun `allowedScopes 为空时不限制（兼容历史数据）`() {
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(
                mockApp(clientId = "svc", allowedScopes = null)
            )
            assertTrue(service.isScopeAllowed("svc", "anything"))
        }
    }

    @Nested
    @DisplayName("intersectPermissions")
    inner class Intersection {

        @Test
        fun `交集只保留双方都有的权限`() {
            val app = setOf("user.read", "user.write")
            val user = setOf("user.write", "user.delete")
            assertEquals(setOf("user.write"), service.intersectPermissions(app, user))
        }

        @Test
        fun `无交集时返回空集`() {
            val app = setOf("a")
            val user = setOf("b")
            assertTrue(service.intersectPermissions(app, user).isEmpty())
        }
    }

    @Nested
    @DisplayName("exchangeToken - delegation（有 actor）")
    inner class DelegationMode {

        @Test
        fun `delegation 模式 - 权限取 app 与 user 的交集`() {
            val subjectJwt = mockJwt(permissions = listOf("user.read", "user.write", "user.delete"))
            val actorJwt = mockJwt(subject = "supplier_a_service", permissions = emptyList())
            `when`(applicationRepository.findAppByClientId("supplier_a_service")).thenReturn(mockApp())

            val resp = service.exchangeToken(
                subjectJwt = subjectJwt,
                actorJwt = actorJwt,
                clientId = "supplier_a_service",
                requestedTokenType = "urn:ietf:params:oauth:token-type:access_token",
                scope = "user.write",
                tenantId = 1L
            )

            assertEquals("delegation", resp.exchangeType)
            assertEquals("supplier_a_service", resp.actorClientId)
            // app allowedScopes = {user.read, user.write}; user perms = {user.read, user.write, user.delete}
            // 交集 = {user.read, user.write}
            assertTrue("user.read" in resp.permissions)
            assertTrue("user.write" in resp.permissions)
            assertFalse("user.delete" in resp.permissions, "user.delete 不在 app allowedScopes，应被裁剪")
        }

        @Test
        fun `delegation 模式 - scope 按客户端 allowedScopes 裁剪`() {
            val subjectJwt = mockJwt(permissions = listOf("user.read"))
            val actorJwt = mockJwt(subject = "svc")
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(mockApp(clientId = "svc"))

            val resp = service.exchangeToken(
                subjectJwt, actorJwt, "svc",
                "urn:ietf:params:oauth:token-type:access_token",
                "user.read admin.delete",  // 请求两个 scope
                1L
            )
            // admin.delete 不在 allowedScopes，应被裁掉
            assertEquals("user.read", resp.scope)
        }
    }

    @Nested
    @DisplayName("exchangeToken - impersonation（无 actor）")
    inner class ImpersonationMode {

        @Test
        fun `impersonation 模式 - 继承用户全部权限`() {
            val subjectJwt = mockJwt(permissions = listOf("user.read", "user.write", "user.delete"))
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(mockApp(clientId = "svc"))

            val resp = service.exchangeToken(
                subjectJwt = subjectJwt,
                actorJwt = null,  // 无 actor → impersonation
                clientId = "svc",
                requestedTokenType = "urn:ietf:params:oauth:token-type:access_token",
                scope = "user.read",
                tenantId = 1L
            )

            assertEquals("impersonation", resp.exchangeType)
            assertNull(resp.actorClientId, "impersonation 不带 actor")
            // 继承用户全部权限（受 maxPermissionLevel 上限，但 tenant_user 级别足够 user.* 前缀）
            assertTrue("user.read" in resp.permissions)
            assertTrue("user.write" in resp.permissions)
            assertTrue("user.delete" in resp.permissions)
        }

        @Test
        fun `impersonation 模式 - scope 原样返回不裁剪`() {
            val subjectJwt = mockJwt(permissions = emptyList())
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(mockApp(clientId = "svc"))

            val resp = service.exchangeToken(
                subjectJwt, null, "svc",
                "urn:ietf:params:oauth:token-type:access_token",
                "admin.everything",  // impersonation 不裁剪
                1L
            )
            assertEquals("admin.everything", resp.scope)
        }
    }

    @Nested
    @DisplayName("maxPermissionLevel 上限")
    inner class PermissionLevelCap {

        @Test
        fun `tenant_user 级别客户端不能获得 system 级权限`() {
            val subjectJwt = mockJwt(permissions = listOf("system:shutdown", "tenant:read", "user.read"))
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(
                mockApp(clientId = "svc", maxPermissionLevel = "tenant_user")
            )

            val resp = service.exchangeToken(subjectJwt, null, "svc", null, null, 1L)

            assertTrue("user.read" in resp.permissions, "user.* 应保留")
            assertFalse("system:shutdown" in resp.permissions, "system:* 需 system_admin，tenant_user 应被裁剪")
            assertFalse("tenant:read" in resp.permissions, "tenant:* 需 tenant_admin，tenant_user 应被裁剪")
        }

        @Test
        fun `system_admin 级别客户端可获得所有权限`() {
            val subjectJwt = mockJwt(permissions = listOf("system:shutdown", "tenant:read", "user.read"))
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(
                mockApp(clientId = "svc", maxPermissionLevel = "system_admin")
            )

            val resp = service.exchangeToken(subjectJwt, null, "svc", null, null, 1L)

            assertEquals(3, resp.permissions.size, "system_admin 不裁剪任何权限")
        }
    }

    @Nested
    @DisplayName("拒绝路径")
    inner class Rejection {

        @Test
        fun `clientId 缺失 - 返回空响应`() {
            val resp = service.exchangeToken(mockJwt(), null, "", null, null, 1L)
            assertEquals("", resp.accessToken)
            assertEquals(0, resp.permissions.size)
            assertNull(resp.exchangeType)
        }

        @Test
        fun `客户端未授权 token-exchange grant - 返回空响应`() {
            `when`(applicationRepository.findAppByClientId("svc")).thenReturn(
                mockApp(clientId = "svc", allowedGrantTypes = """["client_credentials"]""")
            )
            val resp = service.exchangeToken(mockJwt(), null, "svc", null, null, 1L)
            assertEquals("", resp.accessToken)
            assertEquals(0, resp.permissions.size)
        }
    }
}
