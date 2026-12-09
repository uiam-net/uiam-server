package net.uiam.authn.service.impl

import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.context.ApplicationEventPublisher
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationUpdateReq
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IOAuth2TokenService
import net.uiam.authn.service.ISubjectTokenRevocationService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.db.tables.AuthnApplications
import net.uiam.protocol.oidc.repository.UiamRegisteredClientRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.LocalDateTime

/**
 * Task 2: `is_cross_tenant` governance & `UiamRegisteredClientRepository` setting tests.
 */
class ApplicationCrossTenantGovernanceTest {

    private val applicationStore = mock(ApplicationRepository::class.java)
    private val eventPublisher = mock(ApplicationEventPublisher::class.java)
    private val oAuth2TokenService = mock(IOAuth2TokenService::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val tenantService = mock(ITenantBaseService::class.java)
    private val revocationService = mock(ISubjectTokenRevocationService::class.java)
    private val passwordEncoder = BCryptPasswordEncoder(4)

    private lateinit var service: ApplicationAdminServiceImpl

    @BeforeEach
    fun setUp() {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
        service = ApplicationAdminServiceImpl(
            applicationStore = applicationStore,
            eventPublisher = eventPublisher,
            oAuth2TokenService = oAuth2TokenService,
            membershipRepository = membershipRepository,
            tenantService = tenantService,
            passwordEncoder = passwordEncoder,
            subjectTokenRevocationService = revocationService
        )
    }

    @AfterEach
    fun tearDown() {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
    }

    private fun setCallerAuth(role: String) {
        val auth = UsernamePasswordAuthenticationToken.authenticated(
            "caller-user",
            null,
            listOf(SimpleGrantedAuthority(role))
        )
        val ctx = SecurityContextHolder.createEmptyContext()
        ctx.authentication = auth
        SecurityContextHolder.setContext(ctx)
    }

    private fun stubInsertAssignsIdentity() {
        `when`(applicationStore.insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity()))
            .thenAnswer { inv ->
                val e = inv.getArgument<ApplicationEntity>(0)
                if (e.id == null) e.id = 42L
                if (e.uuid.isNullOrBlank()) e.uuid = "app-uuid"
                1
            }
    }

    private fun createReq(isCrossTenant: Boolean) = ApplicationCreateReq(
        code = "cross-app",
        name = "Cross App",
        description = null,
        appType = "WEB",
        redirectUris = listOf("https://app.example.com/callback"),
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null,
        isCrossTenant = isCrossTenant
    )

    private fun updateReq(isCrossTenant: Boolean?) = ApplicationUpdateReq(
        name = "Cross App",
        description = null,
        appType = null,
        redirectUris = listOf("https://app.example.com/callback"),
        grantTypes = emptyList(),
        scopes = emptyList(),
        tokenEndpointAuthMethod = null,
        isDefaultLogin = null,
        logoUrl = null,
        homeUrl = null,
        privacyUrl = null,
        termsUrl = null,
        isCrossTenant = isCrossTenant
    )

    @Test
    fun `createApplication rejects isCrossTenant=true for non-system tenant caller`() {
        setCallerAuth("ROLE_tenant_admin")
        RequestContext.setTenant(10L, "tenant-a")
        `when`(tenantService.getById(10L)).thenReturn(TenantResp(internalId = 10L, code = "tenant-a"))

        val ex = assertThrows<ProblemException> {
            service.createApplication("10", createReq(isCrossTenant = true))
        }

        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)
        verify(applicationStore, never()).insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())
    }

    @Test
    fun `createApplication rejects isCrossTenant=true for ROLE_system_admin operating outside system tenant`() {
        setCallerAuth("ROLE_system_admin")
        RequestContext.setTenant(10L, "tenant-a")
        `when`(tenantService.getById(10L)).thenReturn(TenantResp(internalId = 10L, code = "tenant-a"))

        val ex = assertThrows<ProblemException> {
            service.createApplication("10", createReq(isCrossTenant = true))
        }

        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)
        verify(applicationStore, never()).insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())
    }

    @Test
    fun `createApplication rejects isCrossTenant=true in system tenant when missing ROLE_system_admin`() {
        setCallerAuth("ROLE_tenant_admin")
        RequestContext.setTenant(1L, "system")
        `when`(tenantService.getById(1L)).thenReturn(TenantResp(internalId = 1L, code = "system"))

        val ex = assertThrows<ProblemException> {
            service.createApplication("1", createReq(isCrossTenant = true))
        }

        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)
        verify(applicationStore, never()).insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())
    }

    @Test
    fun `createApplication allows isCrossTenant=true for ROLE_system_admin in system tenant`() {
        setCallerAuth("ROLE_system_admin")
        RequestContext.setTenant(1L, "system")
        `when`(tenantService.getById(1L)).thenReturn(TenantResp(internalId = 1L, code = "system"))
        stubInsertAssignsIdentity()

        val resp = service.createApplication("1", createReq(isCrossTenant = true))

        assertEquals("app-uuid", resp.id)
        verify(applicationStore).insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())
    }

    @Test
    fun `updateApplication rejects isCrossTenant=true for non-system tenant caller`() {
        setCallerAuth("ROLE_tenant_admin")
        RequestContext.setTenant(10L, "tenant-a")
        `when`(tenantService.getById(10L)).thenReturn(TenantResp(internalId = 10L, code = "tenant-a"))
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(
            ApplicationEntity(
                id = 42L,
                uuid = "app-uuid",
                tenantId = 10L,
                clientId = "cross-app",
                name = "Cross App",
                authenticationMethod = "client_secret_basic"
            )
        )

        val ex = assertThrows<ProblemException> {
            service.updateApplication("app-uuid", updateReq(isCrossTenant = true))
        }

        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)
        verify(applicationStore, never()).updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())
    }

    @Test
    fun `updateApplication allows isCrossTenant=true for ROLE_system_admin in system tenant`() {
        setCallerAuth("ROLE_system_admin")
        RequestContext.setTenant(1L, "system")
        `when`(tenantService.getById(1L)).thenReturn(TenantResp(internalId = 1L, code = "system"))
        `when`(applicationStore.findAppByUuidOrId("app-uuid")).thenReturn(
            ApplicationEntity(
                id = 42L,
                uuid = "app-uuid",
                tenantId = 1L,
                clientId = "cross-app",
                name = "Cross App",
                authenticationMethod = "client_secret_basic",
                isCrossTenant = false
            )
        )
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)

        val resp = service.updateApplication("app-uuid", updateReq(isCrossTenant = true))!!

        assertTrue(resp.isCrossTenant)
        verify(applicationStore).updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())
    }

    @Test
    fun `UiamRegisteredClientRepository maps isCrossTenant to uiam_cross_tenant clientSetting`() {
        val t = AuthnApplications.AUTHN_APPLICATIONS
        var rows: List<Record> = emptyList()
        val provider = object : MockDataProvider {
            override fun execute(ctx: MockExecuteContext): Array<MockResult> {
                val result = DSL.using(SQLDialect.MYSQL).newResult(*t.fields())
                rows.forEach { result.add(it) }
                return arrayOf(MockResult(rows.size, result))
            }
        }
        val dsl: DSLContext = DSL.using(MockConnection(provider), SQLDialect.MYSQL)
        val repo = UiamRegisteredClientRepository(dsl, passwordEncoder)

        fun buildRecord(clientId: String, crossTenant: Boolean): Record {
            val rec = dsl.newRecord(t)
            rec.set(t.ID, 42L)
            rec.set(t.UUID, "app-uuid-42")
            rec.set(t.TENANT_ID, 1L)
            rec.set(t.CLIENT_ID, clientId)
            rec.set(t.CLIENT_NAME, "Portal")
            rec.set(t.NAME, "Portal")
            rec.set(t.TYPE, "Traditional")
            rec.set(t.STATUS, 1.toShort())
            rec.set(t.AUTHENTICATION_METHOD, "none")
            rec.set(t.REDIRECT_URIS, """["http://localhost:3003/callback"]""")
            rec.set(t.ALLOWED_GRANT_TYPES, """["authorization_code","refresh_token"]""")
            rec.set(t.ALLOWED_SCOPES, """["openid","profile"]""")
            rec.set(t.IS_CROSS_TENANT, crossTenant)
            rec.set(t.ACCESS_TOKEN_VALIDITY, 3600)
            rec.set(t.REFRESH_TOKEN_VALIDITY, 86400)
            rec.set(t.CREATED_AT, LocalDateTime.now())
            return rec
        }

        rows = listOf(buildRecord("system-login-client", true))
        val crossClient = repo.findByClientId("system-login-client")!!
        assertEquals(true, crossClient.clientSettings.getSetting<Boolean>("uiam.cross_tenant"))

        rows = listOf(buildRecord("tenant-app", false))
        val scopedClient = repo.findByClientId("tenant-app")!!
        assertFalse(scopedClient.clientSettings.getSetting<Boolean>("uiam.cross_tenant")!!)
    }
}
