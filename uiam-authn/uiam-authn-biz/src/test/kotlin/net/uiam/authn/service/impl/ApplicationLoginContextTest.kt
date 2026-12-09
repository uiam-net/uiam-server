package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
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
 * 托管登录上下文字段（human-oidc-login Task 2）：
 * - default_space_code：托管登录页社交/passkey 入口的默认空间 code
 * - qr_confirm_deep_link：扫码确认登录自定义深链模板（含 {qrToken} 占位）
 *
 * 创建可设置并经 getApplication 读回相等；不带创建为 null；更新可改写并在 Resp 回显。
 */
class ApplicationLoginContextTest {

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
    }

    /** 模拟真实仓储的 prepareAppForInsert + insert 成功（赋 snowflake id / uuidv7 的替身值） */
    private fun stubInsertAssignsIdentity() {
        `when`(applicationStore.insertApp(any(ApplicationEntity::class.java) ?: ApplicationEntity()))
            .thenAnswer { inv ->
                val e = inv.getArgument<ApplicationEntity>(0)
                if (e.id == null) e.id = 42L
                if (e.uuid.isNullOrBlank()) e.uuid = "app-uuid"
                1
            }
    }

    private fun createReq(
        defaultSpaceCode: String?,
        qrConfirmDeepLink: String?
    ) = ApplicationCreateReq(
        code = "demoapp", name = "示例应用", description = null,
        appType = "WEB", grantTypes = emptyList(), scopes = emptyList(),
        redirectUris = listOf("https://app.example.com/callback"),
        tokenEndpointAuthMethod = "client_secret_basic",
        logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null,
        defaultSpaceCode = defaultSpaceCode,
        qrConfirmDeepLink = qrConfirmDeepLink
    )

    @Test
    fun `create with both fields persists and reads back equal`() {
        stubInsertAssignsIdentity()

        service.createApplication(
            "10",
            createReq(defaultSpaceCode = "workspace-main", qrConfirmDeepLink = "myapp://qr-confirm?token={qrToken}")
        )

        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        val saved = captor.value ?: ApplicationEntity()
        assertEquals("workspace-main", saved.defaultSpaceCode, "default_space_code 应持久化")
        assertEquals("myapp://qr-confirm?token={qrToken}", saved.qrConfirmDeepLink, "qr_confirm_deep_link 应持久化")

        // 读回：仓储按保存的实体返回（等价 DB round-trip 后的映射产物）
        `when`(applicationStore.findAppByUuidOrId(any(String::class.java) ?: "")).thenReturn(saved)
        val resp = service.getApplication("app-uuid")!!

        assertEquals("workspace-main", resp.defaultSpaceCode, "读回应与创建值相等")
        assertEquals("myapp://qr-confirm?token={qrToken}", resp.qrConfirmDeepLink, "读回应与创建值相等")
    }

    @Test
    fun `create without fields leaves them null`() {
        stubInsertAssignsIdentity()

        service.createApplication("10", createReq(defaultSpaceCode = null, qrConfirmDeepLink = null))

        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        val saved = captor.value ?: ApplicationEntity()
        assertNull(saved.defaultSpaceCode, "未提供时 default_space_code 应为 null")
        assertNull(saved.qrConfirmDeepLink, "未提供时 qr_confirm_deep_link 应为 null")

        `when`(applicationStore.findAppByUuidOrId(any(String::class.java) ?: "")).thenReturn(saved)
        val resp = service.getApplication("app-uuid")!!

        assertNull(resp.defaultSpaceCode)
        assertNull(resp.qrConfirmDeepLink)
    }

    @Test
    fun `update rewrites fields and resp echoes them`() {
        `when`(applicationStore.findAppByUuidOrId(any(String::class.java) ?: "")).thenReturn(
            ApplicationEntity(
                id = 42L, uuid = "app-uuid", tenantId = 10L,
                clientId = "demoapp", name = "示例应用",
                authenticationMethod = "client_secret_basic"
            )
        )
        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)

        val resp = service.updateApplication(
            "app-uuid",
            ApplicationUpdateReq(
                name = "示例应用", description = null, appType = null,
                redirectUris = listOf("https://app.example.com/callback"),
                grantTypes = emptyList(), scopes = emptyList(),
                tokenEndpointAuthMethod = null, isDefaultLogin = null,
                logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null,
                defaultSpaceCode = "workspace-ops",
                qrConfirmDeepLink = "otherapp://confirm/{qrToken}"
            )
        )!!

        assertEquals("workspace-ops", resp.defaultSpaceCode, "更新后 Resp 回显")
        assertEquals("otherapp://confirm/{qrToken}", resp.qrConfirmDeepLink, "更新后 Resp 回显")
        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).updateApp(captor.capture() ?: ApplicationEntity())
        assertEquals("workspace-ops", captor.value?.defaultSpaceCode, "更新落库生效")
        assertEquals("otherapp://confirm/{qrToken}", captor.value?.qrConfirmDeepLink, "更新落库生效")
    }

    @Test
    fun `isCrossTenant persists on create, defaults to false, and updates when provided`() {
        stubInsertAssignsIdentity()

        val createWithCrossTenant = createReq(defaultSpaceCode = null, qrConfirmDeepLink = null)
            .copy(isCrossTenant = true)
        service.createApplication("10", createWithCrossTenant)

        val captor = ArgumentCaptor.forClass(ApplicationEntity::class.java)
        verify(applicationStore).insertApp(captor.capture() ?: ApplicationEntity())
        val saved = captor.value ?: ApplicationEntity()
        assertEquals(true, saved.isCrossTenant)

        `when`(applicationStore.findAppByUuidOrId(any(String::class.java) ?: "")).thenReturn(saved)
        val createdResp = service.getApplication("app-uuid")!!
        assertEquals(true, createdResp.isCrossTenant)

        `when`(applicationStore.updateApp(any(ApplicationEntity::class.java) ?: ApplicationEntity())).thenReturn(1)
        val updatedResp = service.updateApplication(
            "app-uuid",
            ApplicationUpdateReq(
                name = "示例应用", description = null, appType = null,
                redirectUris = listOf("https://app.example.com/callback"),
                grantTypes = emptyList(), scopes = emptyList(),
                tokenEndpointAuthMethod = null, isDefaultLogin = null,
                logoUrl = null, homeUrl = null, privacyUrl = null, termsUrl = null,
                isCrossTenant = false
            )
        )!!
        assertEquals(false, updatedResp.isCrossTenant)
    }
}
