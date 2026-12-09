package net.uiam.authn.service.impl

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authn.event.TokenRevokedEvent
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.repository.OAuth2Repository
import net.uiam.authn.service.ITokenBlacklistService
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.repository.TenantRepository
import net.uiam.protocol.oidc.domain.entity.OAuth2AuthorizationEntity
import java.time.Duration
import java.time.Instant
import java.util.Date

/**
 * [SubjectTokenRevocationServiceImpl] 单测（integration-scenarios 018/024/036）：
 * 成员/应用撤销时"拉黑已知 jti + 删授权记录 + 发布 TokenRevokedEvent"三步闭环，
 * 解析失败的 opaque token 只删记录不拉黑。
 *
 * 验证一律走 captor + `?: dummy`（Kotlin 非空参数下 eq()/anyString() 返回 null
 * 会触发 Intrinsics NPE，是本仓库既定惯例之外的坑）。
 */
class SubjectTokenRevocationServiceImplTest {

    private val oauth2Repository = mock(OAuth2Repository::class.java)
    private val tokenBlacklistService = mock(ITokenBlacklistService::class.java)
    private val activeTokenService = mock(ActiveTokenServiceImpl::class.java)
    private val applicationRepository = mock(ApplicationRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)

    private lateinit var service: SubjectTokenRevocationServiceImpl

    @BeforeEach
    fun setUp() {
        `when`(applicationRepository.findAppById(42L))
            .thenReturn(net.uiam.authn.domain.entity.ApplicationEntity(id = 42L, tenantId = 1L))
        service = SubjectTokenRevocationServiceImpl(
            oauth2Repository = oauth2Repository,
            tokenBlacklistService = tokenBlacklistService,
            activeTokenService = activeTokenService,
            applicationRepository = applicationRepository,
            tenantRepository = tenantRepository,
            eventPublisher = eventPublisher
        )
    }

    private fun signedJwt(jti: String, expiresIn: Duration = Duration.ofHours(1), tenantId: Long = 1, membershipId: Long = 10): String {
        val claims = JWTClaimsSet.Builder()
            .jwtID(jti)
            .claim("tenant_id", tenantId)
            .claim("membership_id", membershipId)
            .expirationTime(Date.from(Instant.now().plus(expiresIn)))
            .build()
        val jwt = SignedJWT(JWSHeader(JWSAlgorithm.HS256), claims)
        jwt.sign(MACSigner("0123456789abcdef0123456789abcdef"))
        return jwt.serialize()
    }

    private fun authzRow(id: Long, accessToken: String?): OAuth2AuthorizationEntity =
        OAuth2AuthorizationEntity(id = id, registeredClientId = "42", accessTokenValue = accessToken, principalName = "alice")

    private val dummyEvent = TokenRevokedEvent(
        tenantId = 0L, tenantCode = null, subjectType = "member",
        subjectUuid = null, revokedCount = 0, reason = "dummy"
    )

    @Test
    fun `same login name in another tenant never revokes that member or an unrelated machine`() {
        val machine = authzRow(203L, null).apply { authorizationGrantType = "client_credentials" }
        `when`(oauth2Repository.listAuthzByPrincipalName("alice")).thenReturn(listOf(
            authzRow(201L, signedJwt("own")),
            authzRow(202L, signedJwt("other", tenantId = 2, membershipId = 20)),
            machine,
        ))
        `when`(oauth2Repository.deleteAuthzById(201L)).thenReturn(1)

        assertEquals(1, service.revokeMembershipTokens(tenantId = 1, membershipId = 10, username = "alice"))
        verify(oauth2Repository, never()).deleteAuthzById(202L)
        verify(oauth2Repository, never()).deleteAuthzById(203L)
    }

    @Test
    fun `revokeMembershipTokens blacklists active jtis and authz rows then publishes member event`() {
        `when`(tenantRepository.findTenantById(1L))
            .thenReturn(TenantEntity(id = 1L, uuid = "t-1", code = "crm-1001", name = "CRM", status = 1))
        `when`(activeTokenService.getActiveTokensByTenant(10L, "crm-1001"))
            .thenReturn(setOf("jti-active-1", "jti-active-2"))
        `when`(oauth2Repository.listAuthzByPrincipalName("alice")).thenReturn(
            listOf(
                authzRow(101L, signedJwt("jti-jwt")),
                authzRow(102L, "opaque-not-a-jwt")
            )
        )
        `when`(oauth2Repository.deleteAuthzById(101L)).thenReturn(1)
        `when`(oauth2Repository.deleteAuthzById(102L)).thenReturn(1)

        val revoked = service.revokeMembershipTokens(
            tenantId = 1L, membershipId = 10L, username = "alice", membershipUuid = "m-10"
        )

        assertEquals(2, revoked)

        // 三次拉黑：活跃集合 2 笔（默认 TTL=null 兜底）+ 授权行 JWT 1 笔（剩余有效期）
        val jtiCaptor = ArgumentCaptor.forClass(String::class.java)
        val reasonCaptor = ArgumentCaptor.forClass(String::class.java)
        val ttlCaptor = ArgumentCaptor.forClass(Duration::class.java)
        verify(tokenBlacklistService, times(3)).addToBlacklist(
            jtiCaptor.capture() ?: "",
            reasonCaptor.capture() ?: "",
            ttlCaptor.capture()
        )
        assertEquals(setOf("jti-active-1", "jti-active-2", "jti-jwt"), jtiCaptor.allValues.toSet())
        assertEquals(setOf("admin_revoke"), reasonCaptor.allValues.toSet())
        val jwtTtl = ttlCaptor.allValues[jtiCaptor.allValues.indexOf("jti-jwt")]
        assertNotNull(jwtTtl, "授权行 JWT 按剩余有效期拉黑")
        assertTrue(jwtTtl!!.seconds > 0)

        verify(oauth2Repository).deleteAuthzById(101L)
        verify(oauth2Repository).deleteAuthzById(102L)

        val eventCaptor = ArgumentCaptor.forClass(TokenRevokedEvent::class.java)
        verify(eventPublisher).publishEvent(eventCaptor.capture() ?: dummyEvent)
        val event = eventCaptor.value!!
        assertEquals("member", event.subjectType)
        assertEquals("m-10", event.subjectUuid)
        assertEquals("member_disabled", event.reason)
        assertEquals(2, event.revokedCount)
    }

    @Test
    fun `revokeMembershipTokens without username still blacklists active jtis and publishes zero-count event`() {
        `when`(tenantRepository.findTenantById(1L))
            .thenReturn(TenantEntity(id = 1L, uuid = "t-1", code = "crm-1001", name = "CRM", status = 1))
        `when`(activeTokenService.getActiveTokensByTenant(10L, "crm-1001")).thenReturn(setOf("jti-active-1"))

        val revoked = service.revokeMembershipTokens(tenantId = 1L, membershipId = 10L, username = null)

        assertEquals(0, revoked)
        verify(tokenBlacklistService).addToBlacklist("jti-active-1", "admin_revoke", null)
        // Batch 1 修复：离职/禁用时亦须按 membershipId 字符串清理 RFC 8693 委托令牌行
        verify(oauth2Repository).listAuthzByPrincipalName("10")

        val eventCaptor = ArgumentCaptor.forClass(TokenRevokedEvent::class.java)
        verify(eventPublisher).publishEvent(eventCaptor.capture() ?: dummyEvent)
        assertEquals(0, eventCaptor.value!!.revokedCount)
    }

    @Test
    fun `blacklist failure on active jti does not abort membership revocation`() {
        `when`(tenantRepository.findTenantById(1L)).thenReturn(null)
        `when`(activeTokenService.getActiveTokensByTenant(10L, "default")).thenReturn(setOf("jti-active-1"))
        `when`(tokenBlacklistService.addToBlacklist("jti-active-1", "admin_revoke", null))
            .thenThrow(RuntimeException("redis down"))
        `when`(oauth2Repository.listAuthzByPrincipalName("alice")).thenReturn(listOf(authzRow(101L, null)))
        `when`(oauth2Repository.deleteAuthzById(101L)).thenReturn(1)

        val revoked = service.revokeMembershipTokens(tenantId = 1L, membershipId = 10L, username = "alice")

        assertEquals(1, revoked, "拉黑失败不阻断删授权记录")
    }

    @Test
    fun `revokeClientTokens blacklists jtis deletes rows and publishes application event`() {
        `when`(oauth2Repository.listAuthzByClientId("42")).thenReturn(
            listOf(authzRow(201L, signedJwt("jti-client")))
        )
        `when`(oauth2Repository.deleteAuthzById(201L)).thenReturn(1)
        val app = net.uiam.authn.domain.entity.ApplicationEntity(
            id = 42L, uuid = "app-uuid", tenantId = 1L, clientId = "demoapp"
        )
        `when`(applicationRepository.findAppById(42L)).thenReturn(app)
        `when`(tenantRepository.findTenantById(1L))
            .thenReturn(TenantEntity(id = 1L, uuid = "t-1", code = "crm-1001", name = "CRM", status = 1))

        val revoked = service.revokeClientTokens("42")

        assertEquals(1, revoked)
        val jtiCaptor = ArgumentCaptor.forClass(String::class.java)
        val ttlCaptor = ArgumentCaptor.forClass(Duration::class.java)
        verify(tokenBlacklistService).addToBlacklist(
            jtiCaptor.capture() ?: "",
            ArgumentCaptor.forClass(String::class.java).capture() ?: "",
            ttlCaptor.capture()
        )
        assertEquals("jti-client", jtiCaptor.value)
        assertNotNull(ttlCaptor.value)
        verify(oauth2Repository).deleteAuthzById(201L)

        val eventCaptor = ArgumentCaptor.forClass(TokenRevokedEvent::class.java)
        verify(eventPublisher).publishEvent(eventCaptor.capture() ?: dummyEvent)
        val event = eventCaptor.value!!
        assertEquals("application", event.subjectType)
        assertEquals("app-uuid", event.subjectUuid)
        assertEquals("application_revoked", event.reason)
        assertEquals("crm-1001", event.tenantCode)
    }

    @Test
    fun `revokeClientTokens with unknown app still deletes rows without event`() {
        `when`(oauth2Repository.listAuthzByClientId("999")).thenReturn(
            listOf(authzRow(301L, null), authzRow(302L, null))
        )
        `when`(oauth2Repository.deleteAuthzById(301L)).thenReturn(1)
        `when`(oauth2Repository.deleteAuthzById(302L)).thenReturn(1)
        `when`(applicationRepository.findAppById(999L)).thenReturn(null)

        val revoked = service.revokeClientTokens("999")

        assertEquals(2, revoked)
        verifyNoInteractions(eventPublisher)
    }

    @Test
    fun `expired access token is not blacklisted`() {
        `when`(tenantRepository.findTenantById(1L)).thenReturn(null)
        `when`(activeTokenService.getActiveTokensByTenant(10L, "default")).thenReturn(emptySet())
        `when`(oauth2Repository.listAuthzByPrincipalName("alice"))
            .thenReturn(listOf(authzRow(101L, signedJwt("jti-expired", Duration.ofMinutes(-5)))))
        `when`(oauth2Repository.deleteAuthzById(101L)).thenReturn(1)

        val revoked = service.revokeMembershipTokens(tenantId = 1L, membershipId = 10L, username = "alice")

        assertEquals(1, revoked)
        verifyNoInteractions(tokenBlacklistService)
    }

    @Test
    fun `revokeMembershipTokens deletes rows matching both membershipUuid and username without double-counting`() {
        `when`(tenantRepository.findTenantById(1L))
            .thenReturn(TenantEntity(id = 1L, uuid = "t-1", code = "crm-1001", name = "CRM", status = 1))
        `when`(activeTokenService.getActiveTokensByTenant(10L, "crm-1001")).thenReturn(emptySet())

        val sharedJwt = signedJwt("jti-shared")
        val rowUuidOnly = authzRow(101L, signedJwt("jti-uuid-only")).apply { principalName = "m-uuid-10" }
        val rowOverlap = authzRow(102L, sharedJwt).apply { principalName = "m-uuid-10" }
        val rowUsernameOnly = authzRow(103L, signedJwt("jti-username-only")).apply { principalName = "alice" }

        `when`(oauth2Repository.listAuthzByPrincipalName("m-uuid-10"))
            .thenReturn(listOf(rowUuidOnly, rowOverlap))
        `when`(oauth2Repository.listAuthzByPrincipalName("alice"))
            .thenReturn(listOf(rowOverlap, rowUsernameOnly))
        `when`(oauth2Repository.deleteAuthzById(101L)).thenReturn(1)
        `when`(oauth2Repository.deleteAuthzById(102L)).thenReturn(1)
        `when`(oauth2Repository.deleteAuthzById(103L)).thenReturn(1)

        val revoked = service.revokeMembershipTokens(
            tenantId = 1L,
            membershipId = 10L,
            username = "alice",
            membershipUuid = "m-uuid-10"
        )

        assertEquals(3, revoked, "重叠授权行不得重复计数")
        verify(oauth2Repository, times(1)).deleteAuthzById(101L)
        verify(oauth2Repository, times(1)).deleteAuthzById(102L)
        verify(oauth2Repository, times(1)).deleteAuthzById(103L)

        val jtiCaptor = ArgumentCaptor.forClass(String::class.java)
        val reasonCaptor = ArgumentCaptor.forClass(String::class.java)
        val ttlCaptor = ArgumentCaptor.forClass(Duration::class.java)
        verify(tokenBlacklistService, times(3)).addToBlacklist(
            jtiCaptor.capture() ?: "",
            reasonCaptor.capture() ?: "",
            ttlCaptor.capture()
        )
        assertEquals(listOf("jti-uuid-only", "jti-shared", "jti-username-only"), jtiCaptor.allValues)

        val eventCaptor = ArgumentCaptor.forClass(TokenRevokedEvent::class.java)
        verify(eventPublisher).publishEvent(eventCaptor.capture() ?: dummyEvent)
        assertEquals(3, eventCaptor.value!!.revokedCount)
        assertEquals("m-uuid-10", eventCaptor.value!!.subjectUuid)
    }

    @Test
    fun `revokeMembershipTokens with only membershipUuid revokes authz rows`() {
        `when`(tenantRepository.findTenantById(1L))
            .thenReturn(TenantEntity(id = 1L, uuid = "t-1", code = "crm-1001", name = "CRM", status = 1))
        `when`(activeTokenService.getActiveTokensByTenant(10L, "crm-1001")).thenReturn(emptySet())
        `when`(oauth2Repository.listAuthzByPrincipalName("m-uuid-10"))
            .thenReturn(listOf(authzRow(201L, signedJwt("jti-201")).apply { principalName = "m-uuid-10" }))
        `when`(oauth2Repository.deleteAuthzById(201L)).thenReturn(1)

        val revoked = service.revokeMembershipTokens(
            tenantId = 1L,
            membershipId = 10L,
            username = null,
            membershipUuid = "m-uuid-10"
        )

        assertEquals(1, revoked)
        verify(oauth2Repository, times(1)).listAuthzByPrincipalName("m-uuid-10")
        verify(oauth2Repository, times(1)).deleteAuthzById(201L)
    }
}
